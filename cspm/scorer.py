"""Posture Score calculator implementing diminishing multi-resource penalty and clamping."""

from __future__ import annotations

from typing import Any

from cspm.loader import VALID_SEVERITIES, RulesConfig


def compute_rule_penalty(
    base_weight: float,
    violating_count: int,
    additional_factor: float = 0.25,
    max_multiplier: float = 1.5,
) -> float:
    """Compute P_i = w_i * min(1 + alpha * (k_i - 1), M_max) for k_i >= 1; else 0."""
    if violating_count <= 0:
        return 0.0
    multiplier = min(1.0 + additional_factor * (violating_count - 1), max_multiplier)
    return round(base_weight * multiplier, 4)


def resolve_grade(posture_score: float, grades_cfg: list[dict[str, Any]]) -> tuple[str, str]:
    """Resolve letter grade and Vietnamese label from configured score thresholds."""
    sorted_grades = sorted(grades_cfg, key=lambda g: float(g.get("min_score", 0)), reverse=True)
    for entry in sorted_grades:
        if posture_score >= float(entry.get("min_score", 0)):
            return str(entry.get("grade", "F")), str(entry.get("label", ""))
    return ("F", "Nguy hiem (Phoi nhiem nghiem trong)")


def score_evaluation(
    rules_config: RulesConfig,
    rule_results: list[dict[str, Any]],
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Compute overall Posture Score, raw_penalty, domain scores, and severity breakdown."""
    scoring_cfg = rules_config.scoring
    max_score = float(scoring_cfg.get("max_score", 100))
    min_score = float(scoring_cfg.get("min_score", 0))
    penalty_cfg = scoring_cfg.get("multi_resource_penalty") or {}
    alpha = float(penalty_cfg.get("additional_resource_factor", 0.25))
    max_mult = float(penalty_cfg.get("max_rule_multiplier", 1.5))

    by_severity: dict[str, dict[str, Any]] = {
        sev: {"total": 0, "passed": 0, "failed": 0, "base_weight": 0.0, "penalty": 0.0}
        for sev in VALID_SEVERITIES
    }
    domains = list(rules_config.metadata.get("domains") or ["IAM", "Storage", "Network", "Logging"])
    by_domain: dict[str, dict[str, Any]] = {
        dom: {"total": 0, "passed": 0, "failed": 0, "base_weight": 0.0, "penalty": 0.0, "domain_score": 100.0}
        for dom in domains
    }

    enriched_results: list[dict[str, Any]] = []
    raw_penalty = 0.0
    total_base_weight = 0.0
    passed_rules = 0
    failed_rules = 0

    for item in rule_results:
        base_weight = float(item["base_weight"])
        violating_count = int(item.get("violating_count", 0))
        status = item["status"]
        sev = item["severity"]
        dom = item["domain"]

        penalty = compute_rule_penalty(base_weight, violating_count, alpha, max_mult) if status == "FAIL" else 0.0
        raw_penalty += penalty
        total_base_weight += base_weight

        if status == "PASS":
            passed_rules += 1
        else:
            failed_rules += 1

        sev_bucket = by_severity.setdefault(
            sev, {"total": 0, "passed": 0, "failed": 0, "base_weight": 0.0, "penalty": 0.0}
        )
        sev_bucket["total"] += 1
        sev_bucket["base_weight"] = round(sev_bucket["base_weight"] + base_weight, 2)
        sev_bucket["penalty"] = round(sev_bucket["penalty"] + penalty, 2)
        sev_bucket["passed" if status == "PASS" else "failed"] += 1

        dom_bucket = by_domain.setdefault(
            dom, {"total": 0, "passed": 0, "failed": 0, "base_weight": 0.0, "penalty": 0.0, "domain_score": 100.0}
        )
        dom_bucket["total"] += 1
        dom_bucket["base_weight"] = round(dom_bucket["base_weight"] + base_weight, 2)
        dom_bucket["penalty"] = round(dom_bucket["penalty"] + penalty, 2)
        dom_bucket["passed" if status == "PASS" else "failed"] += 1

        enriched = dict(item)
        enriched["penalty"] = round(penalty, 2)
        enriched_results.append(enriched)

    for dom_bucket in by_domain.values():
        w_dom = dom_bucket["base_weight"]
        p_dom = dom_bucket["penalty"]
        if w_dom > 0:
            dom_bucket["domain_score"] = round(max(0.0, 100.0 * (1.0 - (p_dom / w_dom))), 2)

    raw_penalty_rounded = round(raw_penalty, 2)
    unclamped_score = round(max_score - raw_penalty_rounded, 2)
    posture_score = round(max(min_score, min(max_score, unclamped_score)), 2)
    grade, grade_label = resolve_grade(posture_score, scoring_cfg.get("grades") or [])

    summary = {
        "posture_score": posture_score,
        "unclamped_score": unclamped_score,
        "grade": grade,
        "grade_label": grade_label,
        "raw_penalty": raw_penalty_rounded,
        "total_base_weight": round(total_base_weight, 2),
        "max_capped_weight": round(total_base_weight * max_mult, 2),
        "passed_rules": passed_rules,
        "failed_rules": failed_rules,
        "total_rules": len(rule_results),
        "pass_ratio": f"{passed_rules}/{len(rule_results)}",
        "by_severity": by_severity,
        "by_domain": by_domain,
    }
    return summary, enriched_results
