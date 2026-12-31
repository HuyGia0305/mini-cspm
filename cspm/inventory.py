"""Asset inventory builder and Cloud Security context classifier (Ch6 6.1)."""

from __future__ import annotations

import re
from collections import Counter
from typing import Any

from cspm.loader import NormalizedResource, PlanContext

_KEY_IN_TAG_RE = re.compile(r"(FAKE_DEMO_AKIA[A-Z0-9]{12,}|(?<![A-Z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Z0-9]))")

STANDARD_TAGS = ("Environment", "Owner", "DataClassification", "ManagedBy")

DOMAIN_BY_RESOURCE_TYPE: dict[str, str] = {
    # IAM
    "aws_iam_policy": "IAM",
    "aws_iam_role": "IAM",
    "aws_iam_role_policy": "IAM",
    "aws_iam_role_policy_attachment": "IAM",
    "aws_iam_user": "IAM",
    "aws_iam_user_policy": "IAM",
    "aws_iam_user_policy_attachment": "IAM",
    "aws_iam_group": "IAM",
    "aws_iam_group_policy": "IAM",
    "aws_iam_group_policy_attachment": "IAM",
    "aws_iam_user_group_membership": "IAM",
    "aws_iam_access_key": "IAM",
    "aws_iam_account_password_policy": "IAM",
    # Storage
    "aws_s3_bucket": "Storage",
    "aws_s3_bucket_acl": "Storage",
    "aws_s3_bucket_policy": "Storage",
    "aws_s3_bucket_public_access_block": "Storage",
    "aws_s3_bucket_server_side_encryption_configuration": "Storage",
    "aws_s3_bucket_versioning": "Storage",
    "aws_s3_bucket_ownership_controls": "Storage",
    # Network
    "aws_vpc": "Network",
    "aws_security_group": "Network",
    "aws_default_security_group": "Network",
    "aws_vpc_security_group_ingress_rule": "Network",
    "aws_vpc_security_group_egress_rule": "Network",
    "aws_subnet": "Network",
    "aws_internet_gateway": "Network",
    "aws_route_table": "Network",
    "aws_network_acl": "Network",
    # Logging
    "aws_s3_bucket_logging": "Logging",
    "aws_cloudwatch_log_group": "Logging",
    "aws_cloudwatch_log_metric_filter": "Logging",
    "aws_cloudwatch_metric_alarm": "Logging",
    "aws_sns_topic": "Logging",
    "aws_kms_key": "Logging",
    "aws_kms_alias": "Logging",
    "aws_cloudtrail": "Logging",
    "aws_flow_log": "Logging",
}

ASSET_GROUP_BY_DOMAIN: dict[str, str] = {
    "IAM": "Danh tính",
    "Storage": "Dữ liệu",
    "Network": "Tài nguyên",
    "Logging": "API & Quản trị",
}

ASSET_GROUP_BY_RESOURCE_TYPE: dict[str, str] = {
    "aws_kms_key": "Dữ liệu",
    "aws_kms_alias": "Dữ liệu",
    "aws_iam_account_password_policy": "Danh tính",
}

ALL_ASSET_GROUPS = (
    "Dữ liệu",
    "Danh tính",
    "Tài nguyên",
    "API & Quản trị",
    "Nhà cung cấp",
)

SEVERITY_BASE_LEVEL: dict[str, int] = {
    "Critical": 0,
    "High": 1,
    "Medium": 2,
    "Low": 3,
}

PRIORITY_LABELS: tuple[str, ...] = (
    "P0-Immediate",
    "P1-Urgent",
    "P2-High",
    "P3-Normal",
    "P4-Low",
    "P5-Advisory",
)


def classify_domain(resource_type: str) -> str:
    """Map Terraform resource type to one of the 4 CSPM technical domains."""
    if resource_type in DOMAIN_BY_RESOURCE_TYPE:
        return DOMAIN_BY_RESOURCE_TYPE[resource_type]
    if resource_type.startswith("aws_iam_"):
        return "IAM"
    if resource_type.startswith("aws_s3_"):
        return "Storage"
    if resource_type.startswith(("aws_vpc", "aws_security_group", "aws_default_security_group", "aws_subnet")):
        return "Network"
    if resource_type.startswith(("aws_cloudwatch_", "aws_sns_", "aws_kms_", "aws_cloudtrail", "aws_flow_log")):
        return "Logging"
    return "Other"


def classify_asset_group(resource_type: str, domain: str | None = None) -> str:
    """Map a resource type or domain to the 5 Cloud Security asset groups (Ch6 6.1)."""
    if resource_type in ASSET_GROUP_BY_RESOURCE_TYPE:
        return ASSET_GROUP_BY_RESOURCE_TYPE[resource_type]
    resolved_domain = domain or classify_domain(resource_type)
    return ASSET_GROUP_BY_DOMAIN.get(resolved_domain, "Tài nguyên")


def _sanitize_tag_value(value: str) -> str:
    """Mask access-key-like strings if embedded inside resource tags."""
    def _mask(match: re.Match[str]) -> str:
        raw = match.group(0)
        return f"{raw[:6]}****{raw[-4:]}" if len(raw) > 8 else "****"

    return _KEY_IN_TAG_RE.sub(_mask, value)


def extract_resource_tags(resource: NormalizedResource) -> dict[str, str]:
    """Read merged tags from tags_all and tags on a normalized resource."""
    merged: dict[str, str] = {}
    for field_name in ("tags", "tags_all"):
        raw = resource.values.get(field_name)
        if isinstance(raw, dict):
            for k, v in raw.items():
                if v is not None:
                    merged[str(k)] = str(v)
    return merged


def resolve_env_context(
    resource: NormalizedResource | None,
    plan_ctx: PlanContext,
) -> str:
    """Determine Environment tag context for a resource, falling back to plan variables."""
    if resource is not None:
        tags = extract_resource_tags(resource)
        if tags.get("Environment"):
            return tags["Environment"]
    plan_env = plan_ctx.variables.get("environment")
    if isinstance(plan_env, str) and plan_env.strip():
        return plan_env.strip()
    return "unknown"


def classify_env_tier(env_context: str) -> str:
    """Normalize an Environment label into prod, staging, dev/lab, or unknown."""
    normalized = (env_context or "").strip().lower()
    if not normalized or normalized == "unknown":
        return "unknown"
    if any(token in normalized for token in ("prod", "production", "prd")):
        return "prod"
    if any(token in normalized for token in ("stag", "uat", "preprod")):
        return "staging"
    return "dev/lab"


def compute_context_priority(severity: str, env_context: str, status: str = "FAIL") -> tuple[str, int]:
    """Compute contextual remediation priority label and numeric rank (lower rank = higher urgency).

    Applies Ch6 6.1 risk context (prod > staging > dev/lab) without altering Posture Score weights.
    """
    if status == "PASS":
        return ("Compliant", 99)

    sev_idx = SEVERITY_BASE_LEVEL.get(severity, 3)
    tier = classify_env_tier(env_context)
    tier_offset = {"prod": 0, "staging": 1, "dev/lab": 2, "unknown": 2}.get(tier, 2)
    rank = min(sev_idx + tier_offset, len(PRIORITY_LABELS) - 1)
    return (PRIORITY_LABELS[rank], rank)


def build_asset_inventory(plan_ctx: PlanContext) -> dict[str, Any]:
    """Build structured Asset Inventory across domains, Ch6 6.1 groups, and standard tags."""
    domain_counts: Counter[str] = Counter({"IAM": 0, "Storage": 0, "Network": 0, "Logging": 0})
    asset_group_counts: Counter[str] = Counter({grp: 0 for grp in ALL_ASSET_GROUPS})
    env_counts: Counter[str] = Counter()
    tag_presence: dict[str, int] = {tag: 0 for tag in STANDARD_TAGS}
    resources_detail: list[dict[str, Any]] = []
    fully_tagged_count = 0

    for res in plan_ctx.resources:
        domain = classify_domain(res.type)
        asset_group = classify_asset_group(res.type, domain)
        tags = extract_resource_tags(res)
        env_val = resolve_env_context(res, plan_ctx)

        domain_counts[domain] += 1
        asset_group_counts[asset_group] += 1
        env_counts[env_val] += 1

        present_std_tags = [t for t in STANDARD_TAGS if tags.get(t)]
        for t in present_std_tags:
            tag_presence[t] += 1
        if len(present_std_tags) == len(STANDARD_TAGS):
            fully_tagged_count += 1

        resources_detail.append(
            {
                "address": res.address,
                "type": res.type,
                "domain": domain,
                "asset_group": asset_group,
                "env_context": env_val,
                "owner": tags.get("Owner") or str(plan_ctx.variables.get("owner") or "unknown"),
                "data_classification": tags.get("DataClassification", "unspecified"),
                "managed_by": tags.get("ManagedBy", "unspecified"),
                "has_all_standard_tags": len(present_std_tags) == len(STANDARD_TAGS),
                "tags": {k: _sanitize_tag_value(v) for k, v in tags.items()},
            }
        )

    provider_names = sorted(plan_ctx.provider_configs.keys()) if plan_ctx.provider_configs else []
    total_resources = len(plan_ctx.resources)

    return {
        "total_managed_resources": total_resources,
        "provider_boundary": {
            "asset_group": "Nhà cung cấp",
            "providers": provider_names,
            "note": "Shared responsibility platform boundary (AWS Provider / LocalStack lab endpoint).",
        },
        "by_domain": dict(domain_counts),
        "by_asset_group": dict(asset_group_counts),
        "by_environment": dict(env_counts),
        "tag_compliance": {
            "standard_tags": list(STANDARD_TAGS),
            "fully_tagged_resources": fully_tagged_count,
            "total_resources": total_resources,
            "coverage_per_tag": tag_presence,
        },
        "resources": resources_detail,
    }
