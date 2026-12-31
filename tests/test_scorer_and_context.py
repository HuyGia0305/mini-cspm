"""Unit tests for scorer, contextual priority, loader validation, and CLI."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from cspm.cli import main as cli_main
from cspm.inventory import compute_context_priority
from cspm.loader import load_rules, load_terraform_plan
from cspm.rules_engine import evaluate_all_rules
from cspm.scorer import compute_rule_penalty, score_evaluation

RULES_PATH = Path("rules/rules.yaml")


@pytest.fixture(scope="module")
def rules_config():
    return load_rules(RULES_PATH)


def test_compute_rule_penalty_cap_1_5x():
    # Critical (w=10): k=0 -> 0, k=1 -> 10, k=2 -> 12.5, k=3 -> 15.0, k=5 -> capped at 15.0
    assert compute_rule_penalty(10, 0) == 0.0
    assert compute_rule_penalty(10, 1) == 10.0
    assert compute_rule_penalty(10, 2) == 12.5
    assert compute_rule_penalty(10, 3) == 15.0
    assert compute_rule_penalty(10, 5) == 15.0


def test_score_evaluation_multi_resource_and_floor_clamping(rules_config):
    # Scenario A: 2 buckets fail STG-01 (10 * 1.25 = 12.5) and 1 SG fails NET-01 (10) -> 77.50 (B)
    rule_results_a = []
    for r in rules_config.rules:
        if r.id == "STG-01":
            rule_results_a.append(
                {
                    "rule_id": r.id,
                    "title": r.title,
                    "domain": r.domain,
                    "severity": r.severity,
                    "base_weight": r.base_weight,
                    "status": "FAIL",
                    "violating_count": 2,
                }
            )
        elif r.id == "NET-01":
            rule_results_a.append(
                {
                    "rule_id": r.id,
                    "title": r.title,
                    "domain": r.domain,
                    "severity": r.severity,
                    "base_weight": r.base_weight,
                    "status": "FAIL",
                    "violating_count": 1,
                }
            )
        else:
            rule_results_a.append(
                {
                    "rule_id": r.id,
                    "title": r.title,
                    "domain": r.domain,
                    "severity": r.severity,
                    "base_weight": r.base_weight,
                    "status": "PASS",
                    "violating_count": 0,
                }
            )

    summary_a, _ = score_evaluation(rules_config, rule_results_a)
    assert summary_a["raw_penalty"] == 22.5
    assert summary_a["posture_score"] == 77.5
    assert summary_a["grade"] == "B"
    assert summary_a["passed_rules"] == 16
    assert summary_a["failed_rules"] == 2

    # Scenario B: All 18 rules fail with k=3 each -> raw_penalty = 104 * 1.5 = 156, clamped to 0.00 (F)
    rule_results_b = [
        {
            "rule_id": r.id,
            "title": r.title,
            "domain": r.domain,
            "severity": r.severity,
            "base_weight": r.base_weight,
            "status": "FAIL",
            "violating_count": 3,
        }
        for r in rules_config.rules
    ]
    summary_b, _ = score_evaluation(rules_config, rule_results_b)
    assert summary_b["total_base_weight"] == 104.0
    assert summary_b["max_capped_weight"] == 156.0
    assert summary_b["raw_penalty"] == 156.0
    assert summary_b["unclamped_score"] == -56.0
    assert summary_b["posture_score"] == 0.0
    assert summary_b["grade"] == "F"


def test_context_priority_prod_higher_than_staging_and_lab_without_changing_score(rules_config, tmp_path):
    # Same High/Critical finding across prod vs staging vs lab
    lbl_prod, rank_prod = compute_context_priority("High", "prod", "FAIL")
    lbl_stg, rank_stg = compute_context_priority("High", "staging", "FAIL")
    lbl_lab, rank_lab = compute_context_priority("High", "lab-insecure", "FAIL")
    lbl_dev, rank_dev = compute_context_priority("High", "dev", "FAIL")

    assert rank_prod < rank_stg < rank_lab
    assert rank_lab == rank_dev
    assert lbl_prod == "P1-Urgent"
    assert lbl_stg == "P2-High"
    assert lbl_lab == "P3-Normal"

    # End-to-end invariant: Posture Score is identical for prod vs lab on the exact same violation
    def _scan_with_env(env_name: str, sub: str):
        plan_file = tmp_path / f"{sub}.json"
        plan_file.write_text(
            json.dumps(
                {
                    "format_version": "1.2",
                    "terraform_version": "1.17.3",
                    "planned_values": {
                        "root_module": {
                            "resources": [
                                {
                                    "address": "aws_s3_bucket.data",
                                    "type": "aws_s3_bucket",
                                    "name": "data",
                                    "values": {"bucket": "data", "tags": {"Environment": env_name}},
                                }
                            ]
                        }
                    },
                }
            ),
            encoding="utf-8",
        )
        ctx = load_terraform_plan(plan_file)
        rr, findings = evaluate_all_rules(rules_config, ctx)
        summary, _ = score_evaluation(rules_config, rr)
        stg01_finding = next(f for f in findings if f["rule_id"] == "STG-01")
        return summary["posture_score"], stg01_finding

    score_prod, f_prod = _scan_with_env("prod", "prod")
    score_lab, f_lab = _scan_with_env("lab", "lab")

    assert score_prod == score_lab
    assert f_prod["context_priority_rank"] < f_lab["context_priority_rank"]


def test_loader_rejects_invalid_utf8_and_missing_fields(tmp_path):
    bad_utf8 = tmp_path / "bad_utf8.json"
    bad_utf8.write_bytes(b"\xff\xfe\x00\x00")
    with pytest.raises(ValueError, match="UTF-8"):
        load_terraform_plan(bad_utf8)

    missing_fields = tmp_path / "not_a_plan.json"
    missing_fields.write_text('{"foo": "bar"}', encoding="utf-8")
    with pytest.raises(ValueError, match="missing required fields"):
        load_terraform_plan(missing_fields)


def test_cli_scan_and_compare_end_to_end(tmp_path):
    out_dir = tmp_path / "reports"
    rc1 = cli_main(
        [
            "scan",
            "--plan",
            "evidence/v1_tfplan.json",
            "--tf-dir",
            "infra/terraform/v1-insecure",
            "--out-dir",
            str(out_dir),
            "--prefix",
            "v1",
            "--format",
            "json,md,html",
        ]
    )
    rc2 = cli_main(
        [
            "scan",
            "--plan",
            "evidence/v2_tfplan.json",
            "--tf-dir",
            "infra/terraform/v2-hardened",
            "--out-dir",
            str(out_dir),
            "--prefix",
            "v2",
            "--format",
            "json,md,html",
        ]
    )
    diff_md = out_dir / "diff.md"
    rc3 = cli_main(
        [
            "compare",
            "--before",
            str(out_dir / "v1_scan.json"),
            "--after",
            str(out_dir / "v2_scan.json"),
            "--out",
            str(diff_md),
        ]
    )
    assert rc1 == 0 and rc2 == 0 and rc3 == 0
    assert (out_dir / "v1_scan.json").exists()
    assert (out_dir / "v2_report.html").exists()
    assert diff_md.exists()
    v1_json = json.loads((out_dir / "v1_scan.json").read_text(encoding="utf-8"))
    v2_json = json.loads((out_dir / "v2_scan.json").read_text(encoding="utf-8"))
    assert v1_json["summary"]["passed_rules"] == 3
    assert v2_json["summary"]["passed_rules"] == 18
    assert v2_json["summary"]["posture_score"] == 100.0
