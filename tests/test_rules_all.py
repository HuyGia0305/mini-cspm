"""Unit tests covering PASS and FAIL scenarios for all 18 Mini-CSPM rules and edge cases."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from cspm.loader import load_rules, load_terraform_plan
from cspm.reporter import build_report_payload, render_markdown_report
from cspm.rules_engine import evaluate_all_rules
from cspm.scorer import score_evaluation
from cspm.inventory import build_asset_inventory

RULES_PATH = Path("rules/rules.yaml")


@pytest.fixture(scope="module")
def rules_config():
    return load_rules(RULES_PATH)


def _write_synthetic_plan(
    tmp_path: Path,
    resources: list[dict[str, Any]],
    config_resources: list[dict[str, Any]] | None = None,
    variables: dict[str, Any] | None = None,
) -> Path:
    plan = {
        "format_version": "1.2",
        "terraform_version": "1.17.3",
        "variables": {k: {"value": v} for k, v in (variables or {}).items()},
        "planned_values": {"root_module": {"resources": resources}},
        "configuration": {"root_module": {"resources": config_resources or []}},
    }
    tmp_path.mkdir(parents=True, exist_ok=True)
    plan_file = tmp_path / "plan.json"
    plan_file.write_text(json.dumps(plan), encoding="utf-8")
    return plan_file


def _eval_single_rule(
    rules_config,
    tmp_path: Path,
    rule_id: str,
    resources: list[dict[str, Any]],
    config_resources: list[dict[str, Any]] | None = None,
    variables: dict[str, Any] | None = None,
    tf_dir: Path | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    plan_path = _write_synthetic_plan(tmp_path, resources, config_resources, variables)
    plan_ctx = load_terraform_plan(plan_path, tf_dir=tf_dir)
    rule_results, findings = evaluate_all_rules(rules_config, plan_ctx)
    rule_map = {r["rule_id"]: r for r in rule_results}
    matching_findings = [f for f in findings if f["rule_id"] == rule_id]
    return rule_map[rule_id], matching_findings


# ---------------------------------------------------------------------------
# IAM-01 .. IAM-05
# ---------------------------------------------------------------------------


def test_iam_01_fail_and_pass(rules_config, tmp_path):
    fail_res = [
        {
            "address": "aws_iam_policy.bad",
            "type": "aws_iam_policy",
            "name": "bad",
            "values": {
                "policy": json.dumps(
                    {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
                )
            },
        }
    ]
    res_fail, _ = _eval_single_rule(rules_config, tmp_path / "f", "IAM-01", fail_res)
    assert res_fail["status"] == "FAIL"

    pass_res = [
        {
            "address": "aws_iam_policy.good",
            "type": "aws_iam_policy",
            "name": "good",
            "values": {
                "policy": json.dumps(
                    {
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Action": ["s3:GetObject"],
                                "Resource": "arn:aws:s3:::my-app-bucket/*",
                            }
                        ]
                    }
                )
            },
        }
    ]
    res_pass, _ = _eval_single_rule(rules_config, tmp_path / "p", "IAM-01", pass_res)
    assert res_pass["status"] == "PASS"


def test_iam_02_fail_and_pass(rules_config, tmp_path):
    fail_res = [
        {
            "address": "aws_iam_user_policy_attachment.direct",
            "type": "aws_iam_user_policy_attachment",
            "name": "direct",
            "values": {"user": "alice"},
        }
    ]
    res_fail, _ = _eval_single_rule(rules_config, tmp_path / "f", "IAM-02", fail_res)
    assert res_fail["status"] == "FAIL"

    pass_res = [
        {
            "address": "aws_iam_group_policy_attachment.grp",
            "type": "aws_iam_group_policy_attachment",
            "name": "grp",
            "values": {"group": "admins"},
        }
    ]
    res_pass, _ = _eval_single_rule(rules_config, tmp_path / "p", "IAM-02", pass_res)
    assert res_pass["status"] == "PASS"


def test_iam_03_fail_and_pass(rules_config, tmp_path):
    fail_res = [
        {
            "address": "aws_iam_role.open_role",
            "type": "aws_iam_role",
            "name": "open_role",
            "values": {
                "assume_role_policy": json.dumps(
                    {"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole"}]}
                )
            },
        }
    ]
    res_fail, _ = _eval_single_rule(rules_config, tmp_path / "f", "IAM-03", fail_res)
    assert res_fail["status"] == "FAIL"

    pass_res = [
        {
            "address": "aws_iam_role.scoped_role",
            "type": "aws_iam_role",
            "name": "scoped_role",
            "values": {
                "assume_role_policy": json.dumps(
                    {
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Principal": {"Service": "ec2.amazonaws.com"},
                                "Action": "sts:AssumeRole",
                                "Condition": {"StringEquals": {"aws:SourceAccount": "000000000000"}},
                            }
                        ]
                    }
                )
            },
        }
    ]
    res_pass, _ = _eval_single_rule(rules_config, tmp_path / "p", "IAM-03", pass_res)
    assert res_pass["status"] == "PASS"


def test_iam_04_fail_and_pass(rules_config, tmp_path):
    fail_res = [
        {
            "address": "aws_iam_account_password_policy.weak",
            "type": "aws_iam_account_password_policy",
            "name": "weak",
            "values": {
                "minimum_password_length": 8,
                "require_uppercase_characters": False,
                "require_lowercase_characters": True,
                "require_numbers": True,
                "require_symbols": False,
                "password_reuse_prevention": 1,
                "max_password_age": 180,
            },
        }
    ]
    res_fail, _ = _eval_single_rule(rules_config, tmp_path / "f", "IAM-04", fail_res)
    assert res_fail["status"] == "FAIL"

    # Also FAIL when missing completely
    res_missing, _ = _eval_single_rule(rules_config, tmp_path / "m", "IAM-04", [])
    assert res_missing["status"] == "FAIL"

    pass_res = [
        {
            "address": "aws_iam_account_password_policy.strong",
            "type": "aws_iam_account_password_policy",
            "name": "strong",
            "values": {
                "minimum_password_length": 14,
                "require_uppercase_characters": True,
                "require_lowercase_characters": True,
                "require_numbers": True,
                "require_symbols": True,
                "password_reuse_prevention": 5,
                "max_password_age": 90,
            },
        }
    ]
    res_pass, _ = _eval_single_rule(rules_config, tmp_path / "p", "IAM-04", pass_res)
    assert res_pass["status"] == "PASS"


def test_iam_05_detects_static_key_and_tf_source_and_masks_secret(rules_config, tmp_path):
    fake_key = "FAKE_DEMO_AKIAIOSFODNN7EXAMPLE"
    real_like_key = "AKIA1234567890ABCDEF"
    tf_dir = tmp_path / "tf_bad"
    tf_dir.mkdir()
    (tf_dir / "providers.tf").write_text(
        'provider "aws" {\n  access_key = "test"\n  secret_key = "test"\n}\n',
        encoding="utf-8",
    )
    (tf_dir / "vars.tf").write_text(
        f'variable "demo_key" {{\n  default = "{fake_key}"\n}}\n',
        encoding="utf-8",
    )

    fail_res = [
        {
            "address": "aws_iam_access_key.static",
            "type": "aws_iam_access_key",
            "name": "static",
            "values": {"user": "dev", "status": "Active"},
        },
        {
            "address": "aws_iam_user.dev",
            "type": "aws_iam_user",
            "name": "dev",
            "values": {"name": "dev", "tags": {"Exposed": real_like_key, "Environment": "prod"}},
        },
    ]
    plan_path = _write_synthetic_plan(tmp_path / "f", fail_res)
    (tmp_path / "f").mkdir(exist_ok=True)
    plan_path.write_text(
        json.dumps(
            {
                "format_version": "1.2",
                "terraform_version": "1.17.3",
                "planned_values": {"root_module": {"resources": fail_res}},
            }
        ),
        encoding="utf-8",
    )
    plan_ctx = load_terraform_plan(plan_path, tf_dir=tf_dir)
    inventory = build_asset_inventory(plan_ctx)
    rule_results, findings = evaluate_all_rules(rules_config, plan_ctx)
    summary, enriched = score_evaluation(rules_config, rule_results)
    payload = build_report_payload(rules_config, plan_ctx, inventory, summary, enriched, findings)
    md = render_markdown_report(payload)
    serialized = json.dumps(payload, ensure_ascii=False)

    iam05 = next(r for r in enriched if r["rule_id"] == "IAM-05")
    assert iam05["status"] == "FAIL"
    assert iam05["violating_count"] == 3
    # Full sensitive strings must NEVER appear unmasked in JSON or Markdown reports
    assert fake_key not in serialized
    assert real_like_key not in serialized
    assert fake_key not in md
    assert real_like_key not in md
    assert "****" in md

    # PASS case: only mock provider creds in .tf and no aws_iam_access_key
    tf_clean = tmp_path / "tf_clean"
    tf_clean.mkdir()
    (tf_clean / "providers.tf").write_text(
        'provider "aws" {\n  access_key = "test"\n  secret_key = "test"\n}\n',
        encoding="utf-8",
    )
    res_pass, _ = _eval_single_rule(
        rules_config,
        tmp_path / "p",
        "IAM-05",
        [{"address": "aws_iam_role.runtime", "type": "aws_iam_role", "name": "runtime", "values": {}}],
        tf_dir=tf_clean,
    )
    assert res_pass["status"] == "PASS"


# ---------------------------------------------------------------------------
# STG-01 .. STG-05
# ---------------------------------------------------------------------------


def test_stg_01_fail_and_pass(rules_config, tmp_path):
    fail_res = [
        {"address": "aws_s3_bucket.b", "type": "aws_s3_bucket", "name": "b", "values": {"bucket": "b"}},
        {
            "address": "aws_s3_bucket_public_access_block.pab",
            "type": "aws_s3_bucket_public_access_block",
            "name": "pab",
            "values": {
                "bucket": "b",
                "block_public_acls": True,
                "block_public_policy": False,
                "ignore_public_acls": True,
                "restrict_public_buckets": True,
            },
        },
    ]
    res_fail, _ = _eval_single_rule(rules_config, tmp_path / "f", "STG-01", fail_res)
    assert res_fail["status"] == "FAIL"

    pass_res = [
        {"address": "aws_s3_bucket.b", "type": "aws_s3_bucket", "name": "b", "values": {"bucket": "b"}},
        {
            "address": "aws_s3_bucket_public_access_block.pab",
            "type": "aws_s3_bucket_public_access_block",
            "name": "pab",
            "values": {
                "bucket": "b",
                "block_public_acls": True,
                "block_public_policy": True,
                "ignore_public_acls": True,
                "restrict_public_buckets": True,
            },
        },
    ]
    res_pass, _ = _eval_single_rule(rules_config, tmp_path / "p", "STG-01", pass_res)
    assert res_pass["status"] == "PASS"


def test_stg_02_fail_and_pass(rules_config, tmp_path):
    fail_acl = [
        {
            "address": "aws_s3_bucket_acl.acl",
            "type": "aws_s3_bucket_acl",
            "name": "acl",
            "values": {"acl": "public-read"},
        }
    ]
    res_fail_acl, _ = _eval_single_rule(rules_config, tmp_path / "fa", "STG-02", fail_acl)
    assert res_fail_acl["status"] == "FAIL"

    fail_pol = [
        {
            "address": "aws_s3_bucket_policy.pol",
            "type": "aws_s3_bucket_policy",
            "name": "pol",
            "values": {
                "policy": json.dumps(
                    {"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject"}]}
                )
            },
        }
    ]
    res_fail_pol, _ = _eval_single_rule(rules_config, tmp_path / "fp", "STG-02", fail_pol)
    assert res_fail_pol["status"] == "FAIL"

    pass_res = [
        {
            "address": "aws_s3_bucket_acl.acl",
            "type": "aws_s3_bucket_acl",
            "name": "acl",
            "values": {"acl": "private"},
        },
        {
            "address": "aws_s3_bucket_policy.pol",
            "type": "aws_s3_bucket_policy",
            "name": "pol",
            "values": {
                "policy": json.dumps(
                    {"Statement": [{"Effect": "Deny", "Principal": "*", "Action": "s3:*"}]}
                )
            },
        },
    ]
    res_pass, _ = _eval_single_rule(rules_config, tmp_path / "p", "STG-02", pass_res)
    assert res_pass["status"] == "PASS"


def test_stg_03_fail_and_pass(rules_config, tmp_path):
    fail_res = [{"address": "aws_s3_bucket.b", "type": "aws_s3_bucket", "name": "b", "values": {"bucket": "b"}}]
    res_fail, _ = _eval_single_rule(rules_config, tmp_path / "f", "STG-03", fail_res)
    assert res_fail["status"] == "FAIL"

    pass_res = [
        {"address": "aws_s3_bucket.b", "type": "aws_s3_bucket", "name": "b", "values": {"bucket": "b"}},
        {
            "address": "aws_s3_bucket_server_side_encryption_configuration.sse",
            "type": "aws_s3_bucket_server_side_encryption_configuration",
            "name": "sse",
            "values": {
                "bucket": "b",
                "rule": [{"apply_server_side_encryption_by_default": [{"sse_algorithm": "aws:kms"}]}],
            },
        },
    ]
    res_pass, _ = _eval_single_rule(rules_config, tmp_path / "p", "STG-03", pass_res)
    assert res_pass["status"] == "PASS"


def test_stg_04_fail_and_pass(rules_config, tmp_path):
    fail_res = [
        {"address": "aws_s3_bucket.b", "type": "aws_s3_bucket", "name": "b", "values": {"bucket": "b"}},
        {
            "address": "aws_s3_bucket_versioning.ver",
            "type": "aws_s3_bucket_versioning",
            "name": "ver",
            "values": {"bucket": "b", "versioning_configuration": [{"status": "Suspended"}]},
        },
    ]
    res_fail, _ = _eval_single_rule(rules_config, tmp_path / "f", "STG-04", fail_res)
    assert res_fail["status"] == "FAIL"

    pass_res = [
        {"address": "aws_s3_bucket.b", "type": "aws_s3_bucket", "name": "b", "values": {"bucket": "b"}},
        {
            "address": "aws_s3_bucket_versioning.ver",
            "type": "aws_s3_bucket_versioning",
            "name": "ver",
            "values": {"bucket": "b", "versioning_configuration": [{"status": "Enabled"}]},
        },
    ]
    res_pass, _ = _eval_single_rule(rules_config, tmp_path / "p", "STG-04", pass_res)
    assert res_pass["status"] == "PASS"


def test_stg_05_fail_and_pass(rules_config, tmp_path):
    fail_res = [
        {"address": "aws_s3_bucket.b", "type": "aws_s3_bucket", "name": "b", "values": {"bucket": "b"}},
        {
            "address": "aws_s3_bucket_policy.pol",
            "type": "aws_s3_bucket_policy",
            "name": "pol",
            "values": {"bucket": "b", "policy": json.dumps({"Statement": []})},
        },
    ]
    res_fail, _ = _eval_single_rule(rules_config, tmp_path / "f", "STG-05", fail_res)
    assert res_fail["status"] == "FAIL"

    pass_res = [
        {"address": "aws_s3_bucket.b", "type": "aws_s3_bucket", "name": "b", "values": {"bucket": "b"}},
        {
            "address": "aws_s3_bucket_policy.pol",
            "type": "aws_s3_bucket_policy",
            "name": "pol",
            "values": {
                "bucket": "b",
                "policy": json.dumps(
                    {
                        "Statement": [
                            {
                                "Effect": "Deny",
                                "Principal": "*",
                                "Action": "s3:*",
                                "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                            }
                        ]
                    }
                ),
            },
        },
    ]
    res_pass, _ = _eval_single_rule(rules_config, tmp_path / "p", "STG-05", pass_res)
    assert res_pass["status"] == "PASS"


# ---------------------------------------------------------------------------
# NET-01 .. NET-04
# ---------------------------------------------------------------------------


def test_net_01_fail_and_pass(rules_config, tmp_path):
    fail_res = [
        {
            "address": "aws_security_group.ssh",
            "type": "aws_security_group",
            "name": "ssh",
            "values": {
                "ingress": [{"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}]
            },
        }
    ]
    res_fail, _ = _eval_single_rule(rules_config, tmp_path / "f", "NET-01", fail_res)
    assert res_fail["status"] == "FAIL"

    pass_res = [
        {
            "address": "aws_security_group.ssh",
            "type": "aws_security_group",
            "name": "ssh",
            "values": {
                "ingress": [{"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["10.10.10.0/24"]}]
            },
        }
    ]
    res_pass, _ = _eval_single_rule(rules_config, tmp_path / "p", "NET-01", pass_res)
    assert res_pass["status"] == "PASS"


def test_net_02_fail_and_pass(rules_config, tmp_path):
    fail_res = [
        {
            "address": "aws_security_group.db",
            "type": "aws_security_group",
            "name": "db",
            "values": {
                "ingress": [{"from_port": 5432, "to_port": 5432, "protocol": "tcp", "ipv6_cidr_blocks": ["::/0"]}]
            },
        }
    ]
    res_fail, _ = _eval_single_rule(rules_config, tmp_path / "f", "NET-02", fail_res)
    assert res_fail["status"] == "FAIL"

    fail_all_ports = [
        {
            "address": "aws_security_group.all",
            "type": "aws_security_group",
            "name": "all",
            "values": {
                "ingress": [{"from_port": 0, "to_port": 0, "protocol": "-1", "cidr_blocks": ["0.0.0.0/0"]}]
            },
        }
    ]
    res_fail_all, _ = _eval_single_rule(rules_config, tmp_path / "fa", "NET-02", fail_all_ports)
    assert res_fail_all["status"] == "FAIL"

    pass_res = [
        {
            "address": "aws_security_group.db",
            "type": "aws_security_group",
            "name": "db",
            "values": {
                "ingress": [
                    {
                        "from_port": 5432,
                        "to_port": 5432,
                        "protocol": "tcp",
                        "cidr_blocks": [],
                        "security_groups": ["sg-app"],
                    }
                ]
            },
        }
    ]
    res_pass, _ = _eval_single_rule(rules_config, tmp_path / "p", "NET-02", pass_res)
    assert res_pass["status"] == "PASS"


def test_net_03_fail_unrestricted_and_pass_vpc_cidr(rules_config, tmp_path):
    fail_res = [
        {
            "address": "aws_security_group.egress_all",
            "type": "aws_security_group",
            "name": "egress_all",
            "values": {
                "egress": [{"from_port": 0, "to_port": 0, "protocol": "-1", "cidr_blocks": ["0.0.0.0/0"]}]
            },
        }
    ]
    res_fail, _ = _eval_single_rule(rules_config, tmp_path / "f", "NET-03", fail_res)
    assert res_fail["status"] == "FAIL"

    pass_res = [
        {
            "address": "aws_security_group.egress_vpc",
            "type": "aws_security_group",
            "name": "egress_vpc",
            "values": {
                "egress": [{"from_port": 443, "to_port": 443, "protocol": "tcp", "cidr_blocks": ["10.10.0.0/16"]}]
            },
        }
    ]
    res_pass, _ = _eval_single_rule(rules_config, tmp_path / "p", "NET-03", pass_res)
    assert res_pass["status"] == "PASS"


def test_net_04_missing_default_sg_vs_nonempty_vs_locked(rules_config, tmp_path):
    # Case 1: VPC present without aws_default_security_group -> FAIL
    fail_missing = [
        {"address": "aws_vpc.main", "type": "aws_vpc", "name": "main", "values": {"cidr_block": "10.10.0.0/16"}}
    ]
    res_missing, findings_missing = _eval_single_rule(rules_config, tmp_path / "fm", "NET-04", fail_missing)
    assert res_missing["status"] == "FAIL"
    assert "aws_default_security_group" in findings_missing[0]["evidence"]

    # Case 2: aws_default_security_group declared with open egress -> FAIL
    fail_open = [
        {"address": "aws_vpc.main", "type": "aws_vpc", "name": "main", "values": {"cidr_block": "10.10.0.0/16"}},
        {
            "address": "aws_default_security_group.default",
            "type": "aws_default_security_group",
            "name": "default",
            "values": {
                "ingress": [],
                "egress": [{"from_port": 0, "to_port": 0, "protocol": "-1", "cidr_blocks": ["0.0.0.0/0"]}],
            },
        },
    ]
    cfg_refs = [
        {
            "address": "aws_default_security_group.default",
            "expressions": {"vpc_id": {"references": ["aws_vpc.main.id", "aws_vpc.main"]}},
        }
    ]
    res_open, _ = _eval_single_rule(rules_config, tmp_path / "fo", "NET-04", fail_open, cfg_refs)
    assert res_open["status"] == "FAIL"

    # Case 3: Locked empty aws_default_security_group -> PASS
    pass_locked = [
        {"address": "aws_vpc.main", "type": "aws_vpc", "name": "main", "values": {"cidr_block": "10.10.0.0/16"}},
        {
            "address": "aws_default_security_group.default",
            "type": "aws_default_security_group",
            "name": "default",
            "values": {"ingress": [], "egress": []},
        },
    ]
    res_pass, _ = _eval_single_rule(rules_config, tmp_path / "p", "NET-04", pass_locked, cfg_refs)
    assert res_pass["status"] == "PASS"


# ---------------------------------------------------------------------------
# LOG-01 .. LOG-04
# ---------------------------------------------------------------------------


def test_log_01_fail_and_pass_with_log_archive_exemption(rules_config, tmp_path):
    fail_res = [
        {
            "address": "aws_s3_bucket.app_data",
            "type": "aws_s3_bucket",
            "name": "app_data",
            "values": {"bucket": "app-data", "tags": {"Role": "app-data"}},
        }
    ]
    res_fail, _ = _eval_single_rule(rules_config, tmp_path / "f", "LOG-01", fail_res)
    assert res_fail["status"] == "FAIL"

    # PASS: app_data logs to log_archive; log_archive is exempt both as target_bucket and Role=log-archive
    pass_res = [
        {
            "address": "aws_s3_bucket.app_data",
            "type": "aws_s3_bucket",
            "name": "app_data",
            "values": {"bucket": "app-data", "tags": {"Role": "app-data"}},
        },
        {
            "address": "aws_s3_bucket.log_archive",
            "type": "aws_s3_bucket",
            "name": "log_archive",
            "values": {"bucket": "log-archive"},
        },
        {
            "address": "aws_s3_bucket_logging.app_logging",
            "type": "aws_s3_bucket_logging",
            "name": "app_logging",
            "values": {"target_prefix": "logs/"},
        },
    ]
    cfg_refs = [
        {
            "address": "aws_s3_bucket_logging.app_logging",
            "expressions": {
                "bucket": {"references": ["aws_s3_bucket.app_data.id"]},
                "target_bucket": {"references": ["aws_s3_bucket.log_archive.id"]},
            },
        }
    ]
    res_pass, findings_pass = _eval_single_rule(rules_config, tmp_path / "p", "LOG-01", pass_res, cfg_refs)
    assert res_pass["status"] == "PASS"
    assert "log_archive" in findings_pass[0]["evidence"]


def test_log_02_fail_and_pass(rules_config, tmp_path):
    fail_res = [
        {
            "address": "aws_cloudwatch_log_group.short",
            "type": "aws_cloudwatch_log_group",
            "name": "short",
            "values": {"name": "/app/short", "retention_in_days": 30},
        }
    ]
    res_fail, _ = _eval_single_rule(rules_config, tmp_path / "f", "LOG-02", fail_res)
    assert res_fail["status"] == "FAIL"

    pass_res = [
        {
            "address": "aws_cloudwatch_log_group.long",
            "type": "aws_cloudwatch_log_group",
            "name": "long",
            "values": {"name": "/app/long", "retention_in_days": 90},
        }
    ]
    res_pass, _ = _eval_single_rule(rules_config, tmp_path / "p", "LOG-02", pass_res)
    assert res_pass["status"] == "PASS"


def test_log_03_fail_and_pass(rules_config, tmp_path):
    fail_no_kms = [
        {
            "address": "aws_cloudwatch_log_group.lg",
            "type": "aws_cloudwatch_log_group",
            "name": "lg",
            "values": {"name": "/app/lg", "kms_key_id": None},
        }
    ]
    res_fail1, _ = _eval_single_rule(rules_config, tmp_path / "f1", "LOG-03", fail_no_kms)
    assert res_fail1["status"] == "FAIL"

    fail_no_rot = [
        {
            "address": "aws_kms_key.cmk",
            "type": "aws_kms_key",
            "name": "cmk",
            "values": {"enable_key_rotation": False},
        },
        {
            "address": "aws_cloudwatch_log_group.lg",
            "type": "aws_cloudwatch_log_group",
            "name": "lg",
            "values": {"name": "/app/lg"},
        },
    ]
    cfg_refs = [
        {
            "address": "aws_cloudwatch_log_group.lg",
            "expressions": {"kms_key_id": {"references": ["aws_kms_key.cmk.arn"]}},
        }
    ]
    res_fail2, _ = _eval_single_rule(rules_config, tmp_path / "f2", "LOG-03", fail_no_rot, cfg_refs)
    assert res_fail2["status"] == "FAIL"

    pass_res = [
        {
            "address": "aws_kms_key.cmk",
            "type": "aws_kms_key",
            "name": "cmk",
            "values": {"enable_key_rotation": True},
        },
        {
            "address": "aws_cloudwatch_log_group.lg",
            "type": "aws_cloudwatch_log_group",
            "name": "lg",
            "values": {"name": "/app/lg"},
        },
    ]
    res_pass, _ = _eval_single_rule(rules_config, tmp_path / "p", "LOG-03", pass_res, cfg_refs)
    assert res_pass["status"] == "PASS"


def test_log_04_fail_and_pass(rules_config, tmp_path):
    res_fail, _ = _eval_single_rule(rules_config, tmp_path / "f", "LOG-04", [])
    assert res_fail["status"] == "FAIL"

    pass_res = [
        {"address": "aws_sns_topic.alerts", "type": "aws_sns_topic", "name": "alerts", "values": {"name": "alerts"}},
        {
            "address": "aws_cloudwatch_log_metric_filter.sec",
            "type": "aws_cloudwatch_log_metric_filter",
            "name": "sec",
            "values": {
                "pattern": "{ $.eventName = PutBucketPolicy }",
                "metric_transformation": [{"name": "PolicyChanges", "namespace": "SecMetrics", "value": "1"}],
            },
        },
        {
            "address": "aws_cloudwatch_metric_alarm.alarm",
            "type": "aws_cloudwatch_metric_alarm",
            "name": "alarm",
            "values": {
                "actions_enabled": True,
                "metric_name": "PolicyChanges",
                "namespace": "SecMetrics",
            },
        },
    ]
    cfg_refs = [
        {
            "address": "aws_cloudwatch_metric_alarm.alarm",
            "expressions": {"alarm_actions": {"references": ["aws_sns_topic.alerts.arn"]}},
        }
    ]
    res_pass, _ = _eval_single_rule(rules_config, tmp_path / "p", "LOG-04", pass_res, cfg_refs)
    assert res_pass["status"] == "PASS"
