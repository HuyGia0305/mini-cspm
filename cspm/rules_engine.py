"""Security rules engine evaluating all 18 Mini-CSPM baseline rules."""

from __future__ import annotations

import json
import re
from typing import Any, Callable

from cspm.inventory import (
    classify_asset_group,
    compute_context_priority,
    extract_resource_tags,
    resolve_env_context,
)
from cspm.loader import NormalizedResource, PlanContext, RuleDefinition, RulesConfig

DB_PORTS = frozenset({1433, 3306, 5432, 6379, 27017})
ADMIN_PORTS = frozenset({22, 3389})
PUBLIC_ACLS = frozenset({"public-read", "public-read-write", "authenticated-read"})
PUBLIC_GRANTEE_URIS = (
    "http://acs.amazonaws.com/groups/global/AllUsers",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
)
SECURITY_FILTER_KEYWORDS = (
    "iam",
    "policy",
    "putbucketpolicy",
    "putuserpolicy",
    "putrolepolicy",
    "attachrolepolicy",
    "authorizesecuritygroupingress",
    "securitygroup",
    "createaccesskey",
    "unauthorizedoperation",
    "consolelogin",
)

# Patterns for hardcoded fake/demo or AWS-formatted keys
FAKE_DEMO_KEY_RE = re.compile(r"FAKE_DEMO_AKIA[A-Z0-9]{12,}")
AWS_ACCESS_KEY_RE = re.compile(r"(?<![A-Z0-9])(AKIA|ASIA)[0-9A-Z]{16}(?![A-Z0-9])")
TF_SECRET_ASSIGN_RE = re.compile(
    r"""(?im)^\s*(?:aws_secret_access_key|secret_key|aws_access_key_id|access_key)\s*=\s*"([^"]+)"\s*$"""
)
MOCK_SECRET_VALUES = frozenset({"test", "mock", "dummy", "changeme", ""})


def mask_secret(secret: str) -> str:
    """Mask sensitive key strings so full credentials never appear in reports."""
    cleaned = secret.strip()
    if len(cleaned) <= 8:
        return "****"
    return f"{cleaned[:6]}****{cleaned[-4:]}"


def _parse_policy_document(raw_policy: Any) -> dict[str, Any] | None:
    if isinstance(raw_policy, dict):
        return raw_policy
    if isinstance(raw_policy, str) and raw_policy.strip():
        try:
            parsed = json.loads(raw_policy)
            return parsed if isinstance(parsed, dict) else None
        except json.JSONDecodeError:
            return None
    return None


def _as_list(val: Any) -> list[Any]:
    if val is None:
        return []
    if isinstance(val, list):
        return val
    return [val]


def _get_statements(policy_doc: dict[str, Any]) -> list[dict[str, Any]]:
    raw_stmts = policy_doc.get("Statement")
    return [s for s in _as_list(raw_stmts) if isinstance(s, dict)]


def _is_wildcard_principal(principal: Any) -> bool:
    if principal == "*":
        return True
    if isinstance(principal, dict):
        aws_principal = principal.get("AWS")
        if aws_principal == "*":
            return True
        if isinstance(aws_principal, list) and "*" in aws_principal:
            return True
    return False


def _has_condition(stmt: dict[str, Any]) -> bool:
    cond = stmt.get("Condition")
    return isinstance(cond, dict) and len(cond) > 0


def _resources_of_type(plan_ctx: PlanContext, *types: str) -> list[NormalizedResource]:
    type_set = set(types)
    return [r for r in plan_ctx.resources if r.type in type_set]


def _resolve_bucket_address(
    child_res: NormalizedResource,
    plan_ctx: PlanContext,
    ref_attr: str = "bucket",
) -> str | None:
    """Resolve the parent aws_s3_bucket address referenced by a child S3 resource."""
    for ref_addr in child_res.references.get(ref_attr, []):
        target = plan_ctx.resources_by_address.get(ref_addr)
        if target is not None and target.type == "aws_s3_bucket":
            return target.address

    raw_val = child_res.values.get(ref_attr)
    if isinstance(raw_val, str) and raw_val.strip():
        for bucket_res in _resources_of_type(plan_ctx, "aws_s3_bucket"):
            if (
                bucket_res.address == raw_val
                or bucket_res.name == raw_val
                or bucket_res.values.get("bucket") == raw_val
                or bucket_res.values.get("id") == raw_val
            ):
                return bucket_res.address
        return raw_val
    return None


def _make_finding(
    rule: RuleDefinition,
    resource_address: str,
    status: str,
    env_context: str,
    evidence: str,
    resource_type: str | None = None,
) -> dict[str, Any]:
    asset_group = classify_asset_group(resource_type or rule.resource_type[0], rule.domain)
    prio_label, prio_rank = compute_context_priority(rule.severity, env_context, status)
    return {
        "rule_id": rule.id,
        "title": rule.title,
        "domain": rule.domain,
        "asset_group": asset_group,
        "severity": rule.severity,
        "base_weight": rule.base_weight,
        "resource_address": resource_address,
        "status": status,
        "env_context": env_context,
        "context_priority": prio_label,
        "context_priority_rank": prio_rank,
        "evidence": evidence,
        "remediation": rule.remediation,
    }


def _env_for_plan(plan_ctx: PlanContext) -> str:
    return resolve_env_context(None, plan_ctx)


# ---------------------------------------------------------------------------
# Domain 1: IAM (IAM-01 .. IAM-05)
# ---------------------------------------------------------------------------


def check_iam_01(rule: RuleDefinition, plan_ctx: PlanContext) -> list[dict[str, Any]]:
    """IAM-01: IAM policy grants full administrative wildcard privileges (*/*)."""
    targets = _resources_of_type(plan_ctx, "aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy")
    findings: list[dict[str, Any]] = []
    for res in targets:
        doc = _parse_policy_document(res.values.get("policy"))
        if doc is None:
            continue
        violating_sids: list[str] = []
        for idx, stmt in enumerate(_get_statements(doc)):
            if stmt.get("Effect") != "Allow":
                continue
            actions = [str(a) for a in _as_list(stmt.get("Action"))]
            resources = [str(r) for r in _as_list(stmt.get("Resource"))]
            if ("*" in actions or "*:*" in actions) and ("*" in resources):
                violating_sids.append(str(stmt.get("Sid") or f"Statement[{idx}]"))
        if violating_sids:
            findings.append(
                _make_finding(
                    rule,
                    res.address,
                    "FAIL",
                    resolve_env_context(res, plan_ctx),
                    f"Policy grants Allow Action='*' on Resource='*' (statements: {', '.join(violating_sids)}).",
                    res.type,
                )
            )
    if not findings:
        checked = ", ".join(r.address for r in targets) or "none"
        findings.append(
            _make_finding(
                rule,
                checked,
                "PASS",
                _env_for_plan(plan_ctx),
                "No IAM policy grants wildcard administrative privileges (*/*).",
            )
        )
    return findings


def check_iam_02(rule: RuleDefinition, plan_ctx: PlanContext) -> list[dict[str, Any]]:
    """IAM-02: IAM policies attached directly to IAM users instead of groups or roles."""
    direct_policies = _resources_of_type(plan_ctx, "aws_iam_user_policy", "aws_iam_user_policy_attachment")
    if direct_policies:
        return [
            _make_finding(
                rule,
                res.address,
                "FAIL",
                resolve_env_context(res, plan_ctx),
                f"Policy attached directly to IAM user '{res.values.get('user', 'unknown')}' via {res.type}.",
                res.type,
            )
            for res in direct_policies
        ]

    group_attachments = _resources_of_type(
        plan_ctx,
        "aws_iam_group_policy_attachment",
        "aws_iam_role_policy_attachment",
        "aws_iam_user_group_membership",
    )
    checked = ", ".join(r.address for r in group_attachments) or "aws_iam_user"
    return [
        _make_finding(
            rule,
            checked,
            "PASS",
            _env_for_plan(plan_ctx),
            "No inline or managed IAM policies are attached directly to IAM users.",
        )
    ]


def check_iam_03(rule: RuleDefinition, plan_ctx: PlanContext) -> list[dict[str, Any]]:
    """IAM-03: IAM Role trust policy allows wildcard Principal (*) without restrictions."""
    roles = _resources_of_type(plan_ctx, "aws_iam_role")
    findings: list[dict[str, Any]] = []
    for res in roles:
        doc = _parse_policy_document(res.values.get("assume_role_policy"))
        if doc is None:
            continue
        for idx, stmt in enumerate(_get_statements(doc)):
            if stmt.get("Effect") != "Allow":
                continue
            if _is_wildcard_principal(stmt.get("Principal")) and not _has_condition(stmt):
                sid = str(stmt.get("Sid") or f"Statement[{idx}]")
                findings.append(
                    _make_finding(
                        rule,
                        res.address,
                        "FAIL",
                        resolve_env_context(res, plan_ctx),
                        f"Role trust policy allows wildcard Principal '*' without Condition ({sid}).",
                        res.type,
                    )
                )
                break
    if not findings:
        checked = ", ".join(r.address for r in roles) or "none"
        findings.append(
            _make_finding(
                rule,
                checked,
                "PASS",
                _env_for_plan(plan_ctx),
                "All IAM role trust policies restrict Principal and/or enforce Condition.",
            )
        )
    return findings


def check_iam_04(rule: RuleDefinition, plan_ctx: PlanContext) -> list[dict[str, Any]]:
    """IAM-04: IAM account password policy is missing or does not meet complexity baseline."""
    policies = _resources_of_type(plan_ctx, "aws_iam_account_password_policy")
    if not policies:
        return [
            _make_finding(
                rule,
                "aws_iam_account_password_policy",
                "FAIL",
                _env_for_plan(plan_ctx),
                "Missing 'aws_iam_account_password_policy' resource in Terraform configuration.",
            )
        ]

    findings: list[dict[str, Any]] = []
    for res in policies:
        v = res.values
        failures: list[str] = []
        min_len = v.get("minimum_password_length")
        if not isinstance(min_len, int) or min_len < 14:
            failures.append(f"minimum_password_length={min_len} (<14)")
        for flag in (
            "require_uppercase_characters",
            "require_lowercase_characters",
            "require_numbers",
            "require_symbols",
        ):
            if v.get(flag) is not True:
                failures.append(f"{flag}={v.get(flag)} (!=true)")
        reuse = v.get("password_reuse_prevention")
        if not isinstance(reuse, int) or reuse < 5:
            failures.append(f"password_reuse_prevention={reuse} (<5)")
        max_age = v.get("max_password_age")
        if not isinstance(max_age, int) or max_age < 1 or max_age > 90:
            failures.append(f"max_password_age={max_age} (expected 1..90)")

        if failures:
            findings.append(
                _make_finding(
                    rule,
                    res.address,
                    "FAIL",
                    resolve_env_context(res, plan_ctx),
                    "Password policy fails baseline: " + "; ".join(failures),
                    res.type,
                )
            )
    if not findings:
        return [
            _make_finding(
                rule,
                ", ".join(r.address for r in policies),
                "PASS",
                resolve_env_context(policies[0], plan_ctx),
                "IAM account password policy satisfies length >= 14, complexity, reuse >= 5, and max_age <= 90.",
                policies[0].type,
            )
        ]
    return findings


def _scan_value_for_keys(obj: Any, path_prefix: str = "") -> list[tuple[str, str]]:
    """Recursively scan nested plan values for hardcoded access key patterns."""
    hits: list[tuple[str, str]] = []
    if isinstance(obj, str):
        for pat in (FAKE_DEMO_KEY_RE, AWS_ACCESS_KEY_RE):
            m = pat.search(obj)
            if m:
                hits.append((path_prefix or "value", m.group(0)))
                break
    elif isinstance(obj, dict):
        for k, v in obj.items():
            # Skip mock provider credentials if present
            if k in ("access_key", "secret_key") and str(v).strip().lower() in MOCK_SECRET_VALUES:
                continue
            if k == "tags_all" and isinstance(obj.get("tags"), dict):
                continue
            next_path = f"{path_prefix}.{k}" if path_prefix else str(k)
            hits.extend(_scan_value_for_keys(v, next_path))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            hits.extend(_scan_value_for_keys(item, f"{path_prefix}[{idx}]"))
    return hits


def _strip_provider_blocks(tf_content: str) -> str:
    """Remove provider \"aws\" { ... } blocks so mock LocalStack test/test credentials are ignored."""
    provider_re = re.compile(r'provider\s+"[^"]+"\s*\{')
    result: list[str] = []
    pos = 0
    for match in provider_re.finditer(tf_content):
        result.append(tf_content[pos : match.start()])
        depth = 0
        i = match.end() - 1
        in_string = False
        escape = False
        while i < len(tf_content):
            ch = tf_content[i]
            if in_string:
                if escape:
                    escape = False
                elif ch == "\\":
                    escape = True
                elif ch == '"':
                    in_string = False
            else:
                if ch == '"':
                    in_string = True
                elif ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        i += 1
                        break
            i += 1
        pos = i
    result.append(tf_content[pos:])
    return "".join(result)


def check_iam_05(rule: RuleDefinition, plan_ctx: PlanContext) -> list[dict[str, Any]]:
    """IAM-05: Hardcoded access keys in IaC or long-lived static IAM user access keys."""
    findings: list[dict[str, Any]] = []
    seen_targets: set[str] = set()

    # 1. Static aws_iam_access_key resources
    for res in _resources_of_type(plan_ctx, "aws_iam_access_key"):
        seen_targets.add(res.address)
        masked_key = res.values.get("access_key_id_masked")
        key_note = f", key={masked_key}" if masked_key else ""
        findings.append(
            _make_finding(
                rule,
                res.address,
                "FAIL",
                resolve_env_context(res, plan_ctx),
                f"Long-lived static IAM access key declared for user '{res.values.get('user', 'unknown')}' (status={res.values.get('status', 'Active')}{key_note}).",
                res.type,
            )
        )

    # 2. Hardcoded key patterns in resource values (tags, user_data, etc.)
    for res in plan_ctx.resources:
        if res.address in seen_targets:
            continue
        hits = _scan_value_for_keys(res.values)
        if hits:
            seen_targets.add(res.address)
            masked_details = ", ".join(f"{p}={mask_secret(secret)}" for p, secret in hits[:3])
            findings.append(
                _make_finding(
                    rule,
                    res.address,
                    "FAIL",
                    resolve_env_context(res, plan_ctx),
                    f"Hardcoded key pattern detected in resource attributes ({masked_details}).",
                    res.type,
                )
            )

    # 3. Hardcoded key patterns in plan variables (when not already attached to a specific .tf file or resource)
    var_hits = _scan_value_for_keys(plan_ctx.variables, "var")
    if var_hits and not plan_ctx.tf_sources:
        for vpath, secret in var_hits:
            addr = f"plan:{vpath}"
            if addr not in seen_targets:
                seen_targets.add(addr)
                findings.append(
                    _make_finding(
                        rule,
                        addr,
                        "FAIL",
                        _env_for_plan(plan_ctx),
                        f"Hardcoded key pattern in Terraform variable {vpath} ({mask_secret(secret)}).",
                    )
                )

    # 4. Scan raw .tf source files when --tf-dir is supplied
    for src in plan_ctx.tf_sources:
        scrubbed = _strip_provider_blocks(src.content)
        file_hits: list[tuple[int, str]] = []
        for lineno, line in enumerate(scrubbed.splitlines(), start=1):
            stripped = line.lstrip()
            if stripped.startswith(("#", "//")):
                continue
            matched_secret: str | None = None
            for pat in (FAKE_DEMO_KEY_RE, AWS_ACCESS_KEY_RE):
                m = pat.search(line)
                if m:
                    matched_secret = m.group(0)
                    break
            if matched_secret is None:
                m_assign = TF_SECRET_ASSIGN_RE.match(line)
                if m_assign:
                    candidate = m_assign.group(1).strip()
                    if candidate.lower() not in MOCK_SECRET_VALUES and "${" not in candidate:
                        matched_secret = candidate
            if matched_secret:
                file_hits.append((lineno, mask_secret(matched_secret)))

        if file_hits:
            addr = f"tf_source:{src.rel_path}"
            if addr not in seen_targets:
                seen_targets.add(addr)
                hit_summary = ", ".join(f"L{ln}: {masked}" for ln, masked in file_hits[:5])
                findings.append(
                    _make_finding(
                        rule,
                        addr,
                        "FAIL",
                        _env_for_plan(plan_ctx),
                        f"Hardcoded credential/key pattern found in IaC source ({hit_summary}).",
                    )
                )

    if not findings:
        return [
            _make_finding(
                rule,
                "terraform_iac_source",
                "PASS",
                _env_for_plan(plan_ctx),
                "No hardcoded access keys or static aws_iam_access_key resources detected.",
            )
        ]
    return findings


# ---------------------------------------------------------------------------
# Domain 2: Storage / S3 (STG-01 .. STG-05)
# ---------------------------------------------------------------------------


def _map_bucket_children(
    plan_ctx: PlanContext,
    child_type: str,
    ref_attr: str = "bucket",
) -> dict[str, list[NormalizedResource]]:
    mapping: dict[str, list[NormalizedResource]] = {}
    for child in _resources_of_type(plan_ctx, child_type):
        b_addr = _resolve_bucket_address(child, plan_ctx, ref_attr=ref_attr)
        if b_addr:
            mapping.setdefault(b_addr, []).append(child)
    return mapping


def check_stg_01(rule: RuleDefinition, plan_ctx: PlanContext) -> list[dict[str, Any]]:
    """STG-01: S3 bucket does not enable full Public Access Block settings."""
    buckets = _resources_of_type(plan_ctx, "aws_s3_bucket")
    pabs_by_bucket = _map_bucket_children(plan_ctx, "aws_s3_bucket_public_access_block")
    required_flags = (
        "block_public_acls",
        "block_public_policy",
        "ignore_public_acls",
        "restrict_public_buckets",
    )
    findings: list[dict[str, Any]] = []
    for bucket in buckets:
        pabs = pabs_by_bucket.get(bucket.address, [])
        if not pabs:
            findings.append(
                _make_finding(
                    rule,
                    bucket.address,
                    "FAIL",
                    resolve_env_context(bucket, plan_ctx),
                    "Missing 'aws_s3_bucket_public_access_block' configuration for bucket.",
                    bucket.type,
                )
            )
            continue
        for pab in pabs:
            disabled = [f for f in required_flags if pab.values.get(f) is not True]
            if disabled:
                findings.append(
                    _make_finding(
                        rule,
                        bucket.address,
                        "FAIL",
                        resolve_env_context(bucket, plan_ctx),
                        f"Public Access Block flags disabled/unset on {pab.address}: {', '.join(disabled)}.",
                        bucket.type,
                    )
                )

    if not findings:
        checked = ", ".join(b.address for b in buckets) or "none"
        findings.append(
            _make_finding(
                rule,
                checked,
                "PASS",
                _env_for_plan(plan_ctx),
                "All S3 buckets enable all 4 Public Access Block flags.",
            )
        )
    return findings


def check_stg_02(rule: RuleDefinition, plan_ctx: PlanContext) -> list[dict[str, Any]]:
    """STG-02: S3 bucket exposes public ACL or wildcard Principal (*) bucket policy."""
    findings: list[dict[str, Any]] = []
    acls = _resources_of_type(plan_ctx, "aws_s3_bucket_acl")
    policies = _resources_of_type(plan_ctx, "aws_s3_bucket_policy")

    for acl_res in acls:
        acl_val = str(acl_res.values.get("acl") or "").strip().lower()
        if acl_val in PUBLIC_ACLS:
            findings.append(
                _make_finding(
                    rule,
                    acl_res.address,
                    "FAIL",
                    resolve_env_context(acl_res, plan_ctx),
                    f"S3 bucket ACL is set to public value '{acl_val}'.",
                    acl_res.type,
                )
            )
            continue
        acp_list = _as_list(acl_res.values.get("access_control_policy"))
        for acp in acp_list:
            if not isinstance(acp, dict):
                continue
            for grant in _as_list(acp.get("grant")):
                if not isinstance(grant, dict):
                    continue
                for grantee in _as_list(grant.get("grantee")):
                    if isinstance(grantee, dict) and grantee.get("uri") in PUBLIC_GRANTEE_URIS:
                        findings.append(
                            _make_finding(
                                rule,
                                acl_res.address,
                                "FAIL",
                                resolve_env_context(acl_res, plan_ctx),
                                f"S3 bucket ACL grant targets public group URI '{grantee.get('uri')}'.",
                                acl_res.type,
                            )
                        )
                        break

    for pol_res in policies:
        doc = _parse_policy_document(pol_res.values.get("policy"))
        if doc is None:
            continue
        for idx, stmt in enumerate(_get_statements(doc)):
            if stmt.get("Effect") != "Allow":
                continue
            if _is_wildcard_principal(stmt.get("Principal")) and not _has_condition(stmt):
                sid = str(stmt.get("Sid") or f"Statement[{idx}]")
                findings.append(
                    _make_finding(
                        rule,
                        pol_res.address,
                        "FAIL",
                        resolve_env_context(pol_res, plan_ctx),
                        f"S3 bucket policy allows anonymous wildcard Principal '*' without Condition ({sid}).",
                        pol_res.type,
                    )
                )
                break

    if not findings:
        checked = ", ".join(r.address for r in [*acls, *policies]) or "aws_s3_bucket"
        findings.append(
            _make_finding(
                rule,
                checked,
                "PASS",
                _env_for_plan(plan_ctx),
                "No S3 bucket exposes public ACLs or unconditional Allow Principal='*' bucket policies.",
            )
        )
    return findings


def check_stg_03(rule: RuleDefinition, plan_ctx: PlanContext) -> list[dict[str, Any]]:
    """STG-03: S3 bucket does not configure default Server-Side Encryption (SSE)."""
    buckets = _resources_of_type(plan_ctx, "aws_s3_bucket")
    sse_by_bucket = _map_bucket_children(plan_ctx, "aws_s3_bucket_server_side_encryption_configuration")
    findings: list[dict[str, Any]] = []

    for bucket in buckets:
        sse_list = sse_by_bucket.get(bucket.address, [])
        if not sse_list:
            findings.append(
                _make_finding(
                    rule,
                    bucket.address,
                    "FAIL",
                    resolve_env_context(bucket, plan_ctx),
                    "Missing 'aws_s3_bucket_server_side_encryption_configuration' for bucket.",
                    bucket.type,
                )
            )
            continue

        valid = False
        for sse in sse_list:
            for rule_block in _as_list(sse.values.get("rule")):
                if not isinstance(rule_block, dict):
                    continue
                for default_cfg in _as_list(rule_block.get("apply_server_side_encryption_by_default")):
                    if isinstance(default_cfg, dict) and default_cfg.get("sse_algorithm") in ("AES256", "aws:kms"):
                        valid = True
        if not valid:
            findings.append(
                _make_finding(
                    rule,
                    bucket.address,
                    "FAIL",
                    resolve_env_context(bucket, plan_ctx),
                    "S3 SSE configuration does not specify AES256 or aws:kms algorithm.",
                    bucket.type,
                )
            )

    if not findings:
        checked = ", ".join(b.address for b in buckets) or "none"
        findings.append(
            _make_finding(
                rule,
                checked,
                "PASS",
                _env_for_plan(plan_ctx),
                "All S3 buckets configure default Server-Side Encryption (AES256/aws:kms).",
            )
        )
    return findings


def check_stg_04(rule: RuleDefinition, plan_ctx: PlanContext) -> list[dict[str, Any]]:
    """STG-04: S3 bucket versioning is not enabled for data integrity and recovery."""
    buckets = _resources_of_type(plan_ctx, "aws_s3_bucket")
    ver_by_bucket = _map_bucket_children(plan_ctx, "aws_s3_bucket_versioning")
    findings: list[dict[str, Any]] = []

    for bucket in buckets:
        ver_list = ver_by_bucket.get(bucket.address, [])
        if not ver_list:
            findings.append(
                _make_finding(
                    rule,
                    bucket.address,
                    "FAIL",
                    resolve_env_context(bucket, plan_ctx),
                    "Missing 'aws_s3_bucket_versioning' configuration for bucket.",
                    bucket.type,
                )
            )
            continue
        enabled = False
        for ver in ver_list:
            for vc in _as_list(ver.values.get("versioning_configuration")):
                if isinstance(vc, dict) and vc.get("status") == "Enabled":
                    enabled = True
        if not enabled:
            findings.append(
                _make_finding(
                    rule,
                    bucket.address,
                    "FAIL",
                    resolve_env_context(bucket, plan_ctx),
                    "S3 bucket versioning status is not set to 'Enabled'.",
                    bucket.type,
                )
            )

    if not findings:
        checked = ", ".join(b.address for b in buckets) or "none"
        findings.append(
            _make_finding(
                rule,
                checked,
                "PASS",
                _env_for_plan(plan_ctx),
                "All S3 buckets have versioning status = 'Enabled'.",
            )
        )
    return findings


def _statement_denies_insecure_transport(stmt: dict[str, Any]) -> bool:
    if stmt.get("Effect") != "Deny":
        return False
    if not _is_wildcard_principal(stmt.get("Principal")):
        return False
    actions = [str(a).lower() for a in _as_list(stmt.get("Action"))]
    if "s3:*" not in actions and "*" not in actions:
        return False
    cond = stmt.get("Condition")
    if not isinstance(cond, dict):
        return False
    for op_name in ("Bool", "BoolIfExists"):
        op_block = cond.get(op_name)
        if isinstance(op_block, dict):
            for k, v in op_block.items():
                if str(k).lower() == "aws:securetransport":
                    vals = [str(x).lower() for x in _as_list(v)]
                    if "false" in vals:
                        return True
    return False


def check_stg_05(rule: RuleDefinition, plan_ctx: PlanContext) -> list[dict[str, Any]]:
    """STG-05: S3 bucket policy does not enforce HTTPS/TLS in transit (aws:SecureTransport)."""
    buckets = _resources_of_type(plan_ctx, "aws_s3_bucket")
    pol_by_bucket = _map_bucket_children(plan_ctx, "aws_s3_bucket_policy")
    findings: list[dict[str, Any]] = []

    for bucket in buckets:
        pol_list = pol_by_bucket.get(bucket.address, [])
        if not pol_list:
            findings.append(
                _make_finding(
                    rule,
                    bucket.address,
                    "FAIL",
                    resolve_env_context(bucket, plan_ctx),
                    "Missing 'aws_s3_bucket_policy' enforcing Deny when aws:SecureTransport == false.",
                    bucket.type,
                )
            )
            continue

        enforces_tls = False
        for pol in pol_list:
            doc = _parse_policy_document(pol.values.get("policy"))
            if doc is None:
                continue
            if any(_statement_denies_insecure_transport(s) for s in _get_statements(doc)):
                enforces_tls = True
                break
        if not enforces_tls:
            findings.append(
                _make_finding(
                    rule,
                    bucket.address,
                    "FAIL",
                    resolve_env_context(bucket, plan_ctx),
                    "Bucket policy lacks Deny statement for aws:SecureTransport = 'false'.",
                    bucket.type,
                )
            )

    if not findings:
        checked = ", ".join(b.address for b in buckets) or "none"
        findings.append(
            _make_finding(
                rule,
                checked,
                "PASS",
                _env_for_plan(plan_ctx),
                "All S3 bucket policies enforce HTTPS/TLS via Deny aws:SecureTransport = 'false'.",
            )
        )
    return findings


# ---------------------------------------------------------------------------
# Domain 3: Network / Security Group (NET-01 .. NET-04)
# ---------------------------------------------------------------------------


def _has_public_cidr(rule_obj: dict[str, Any]) -> list[str]:
    found: list[str] = []
    v4 = [str(c) for c in _as_list(rule_obj.get("cidr_blocks"))]
    v6 = [str(c) for c in _as_list(rule_obj.get("ipv6_cidr_blocks"))]
    if "0.0.0.0/0" in v4 or rule_obj.get("cidr_ipv4") == "0.0.0.0/0":
        found.append("0.0.0.0/0")
    if "::/0" in v6 or rule_obj.get("cidr_ipv6") == "::/0":
        found.append("::/0")
    return found


def _rule_covers_ports(rule_obj: dict[str, Any], target_ports: frozenset[int]) -> list[int]:
    proto = str(rule_obj.get("protocol") if rule_obj.get("protocol") is not None else "").lower()
    if proto in ("-1", "all"):
        return sorted(target_ports)
    fport = rule_obj.get("from_port")
    tport = rule_obj.get("to_port")
    if isinstance(fport, int) and isinstance(tport, int):
        if fport == -1 or tport == -1:
            return sorted(target_ports)
        low, high = min(fport, tport), max(fport, tport)
        return sorted(p for p in target_ports if low <= p <= high)
    return []


def _rule_covers_all_ports(rule_obj: dict[str, Any]) -> bool:
    proto = str(rule_obj.get("protocol") if rule_obj.get("protocol") is not None else "").lower()
    if proto in ("-1", "all"):
        return True
    fport = rule_obj.get("from_port")
    tport = rule_obj.get("to_port")
    return isinstance(fport, int) and isinstance(tport, int) and fport <= 0 and tport >= 65535


def check_net_01(rule: RuleDefinition, plan_ctx: PlanContext) -> list[dict[str, Any]]:
    """NET-01: Security Group exposes management ports SSH (22) or RDP (3389) to the Internet."""
    sgs = _resources_of_type(plan_ctx, "aws_security_group")
    standalone_ingress = _resources_of_type(plan_ctx, "aws_vpc_security_group_ingress_rule")
    findings: list[dict[str, Any]] = []

    for sg in sgs:
        exposed: list[str] = []
        for ir in _as_list(sg.values.get("ingress")):
            if not isinstance(ir, dict):
                continue
            cidrs = _has_public_cidr(ir)
            ports = _rule_covers_ports(ir, ADMIN_PORTS)
            if cidrs and ports:
                exposed.append(f"ports {ports} from {','.join(cidrs)}")
        if exposed:
            findings.append(
                _make_finding(
                    rule,
                    sg.address,
                    "FAIL",
                    resolve_env_context(sg, plan_ctx),
                    "Management port(s) exposed to Internet: " + "; ".join(exposed),
                    sg.type,
                )
            )

    for ir_res in standalone_ingress:
        cidrs = _has_public_cidr(ir_res.values)
        ports = _rule_covers_ports(ir_res.values, ADMIN_PORTS)
        if cidrs and ports:
            findings.append(
                _make_finding(
                    rule,
                    ir_res.address,
                    "FAIL",
                    resolve_env_context(ir_res, plan_ctx),
                    f"Ingress rule exposes management ports {ports} to {','.join(cidrs)}.",
                    ir_res.type,
                )
            )

    if not findings:
        checked = ", ".join(r.address for r in [*sgs, *standalone_ingress]) or "none"
        findings.append(
            _make_finding(
                rule,
                checked,
                "PASS",
                _env_for_plan(plan_ctx),
                "No Security Group exposes SSH (22) or RDP (3389) to 0.0.0.0/0 or ::/0.",
            )
        )
    return findings


def check_net_02(rule: RuleDefinition, plan_ctx: PlanContext) -> list[dict[str, Any]]:
    """NET-02: Security Group exposes database ports or all ports (-1) to the Internet."""
    sgs = _resources_of_type(plan_ctx, "aws_security_group")
    standalone_ingress = _resources_of_type(plan_ctx, "aws_vpc_security_group_ingress_rule")
    findings: list[dict[str, Any]] = []

    for sg in sgs:
        exposed: list[str] = []
        for ir in _as_list(sg.values.get("ingress")):
            if not isinstance(ir, dict):
                continue
            cidrs = _has_public_cidr(ir)
            if not cidrs:
                continue
            if _rule_covers_all_ports(ir):
                exposed.append(f"all ports/protocol={ir.get('protocol')} from {','.join(cidrs)}")
            else:
                db_hits = _rule_covers_ports(ir, DB_PORTS)
                if db_hits:
                    exposed.append(f"DB ports {db_hits} from {','.join(cidrs)}")
        if exposed:
            findings.append(
                _make_finding(
                    rule,
                    sg.address,
                    "FAIL",
                    resolve_env_context(sg, plan_ctx),
                    "Database or all-port ingress exposed to Internet: " + "; ".join(exposed),
                    sg.type,
                )
            )

    for ir_res in standalone_ingress:
        cidrs = _has_public_cidr(ir_res.values)
        if not cidrs:
            continue
        db_hits = _rule_covers_ports(ir_res.values, DB_PORTS)
        if _rule_covers_all_ports(ir_res.values) or db_hits:
            findings.append(
                _make_finding(
                    rule,
                    ir_res.address,
                    "FAIL",
                    resolve_env_context(ir_res, plan_ctx),
                    f"Ingress rule exposes DB/all ports ({db_hits or 'all'}) to {','.join(cidrs)}.",
                    ir_res.type,
                )
            )

    if not findings:
        checked = ", ".join(r.address for r in [*sgs, *standalone_ingress]) or "none"
        findings.append(
            _make_finding(
                rule,
                checked,
                "PASS",
                _env_for_plan(plan_ctx),
                "No Security Group exposes database ports or all-port ingress to 0.0.0.0/0 or ::/0.",
            )
        )
    return findings


def check_net_03(rule: RuleDefinition, plan_ctx: PlanContext) -> list[dict[str, Any]]:
    """NET-03: Security Group allows unrestricted outbound (egress) traffic to 0.0.0.0/0."""
    sgs = _resources_of_type(plan_ctx, "aws_security_group")
    standalone_egress = _resources_of_type(plan_ctx, "aws_vpc_security_group_egress_rule")
    findings: list[dict[str, Any]] = []

    for sg in sgs:
        bad_egress: list[str] = []
        for er in _as_list(sg.values.get("egress")):
            if not isinstance(er, dict):
                continue
            cidrs = _has_public_cidr(er)
            if cidrs and _rule_covers_all_ports(er):
                bad_egress.append(f"protocol={er.get('protocol')} to {','.join(cidrs)}")
        if bad_egress:
            findings.append(
                _make_finding(
                    rule,
                    sg.address,
                    "FAIL",
                    resolve_env_context(sg, plan_ctx),
                    "Unrestricted outbound egress allowed: " + "; ".join(bad_egress),
                    sg.type,
                )
            )

    for er_res in standalone_egress:
        cidrs = _has_public_cidr(er_res.values)
        if cidrs and _rule_covers_all_ports(er_res.values):
            findings.append(
                _make_finding(
                    rule,
                    er_res.address,
                    "FAIL",
                    resolve_env_context(er_res, plan_ctx),
                    f"Egress rule allows all outbound traffic to {','.join(cidrs)}.",
                    er_res.type,
                )
            )

    if not findings:
        checked = ", ".join(r.address for r in [*sgs, *standalone_egress]) or "none"
        findings.append(
            _make_finding(
                rule,
                checked,
                "PASS",
                _env_for_plan(plan_ctx),
                "All workload Security Groups restrict egress (no unrestricted protocol=-1/0-65535 to 0.0.0.0/0 or ::/0).",
            )
        )
    return findings


def check_net_04(rule: RuleDefinition, plan_ctx: PlanContext) -> list[dict[str, Any]]:
    """NET-04: VPC default Security Group retains open ingress or egress rules."""
    vpcs = _resources_of_type(plan_ctx, "aws_vpc")
    default_sgs = _resources_of_type(plan_ctx, "aws_default_security_group")
    findings: list[dict[str, Any]] = []

    managed_vpcs: set[str] = set()
    for dsg in default_sgs:
        for ref_addr in dsg.references.get("vpc_id", []):
            managed_vpcs.add(ref_addr)
        vpc_val = dsg.values.get("vpc_id")
        if isinstance(vpc_val, str) and vpc_val:
            managed_vpcs.add(vpc_val)

        ingress_rules = _as_list(dsg.values.get("ingress"))
        egress_rules = _as_list(dsg.values.get("egress"))
        if ingress_rules or egress_rules:
            findings.append(
                _make_finding(
                    rule,
                    dsg.address,
                    "FAIL",
                    resolve_env_context(dsg, plan_ctx),
                    f"Default Security Group retains {len(ingress_rules)} ingress and {len(egress_rules)} egress rule(s).",
                    dsg.type,
                )
            )

    for vpc in vpcs:
        vpc_id_val = vpc.values.get("id")
        is_locked = vpc.address in managed_vpcs or (isinstance(vpc_id_val, str) and vpc_id_val in managed_vpcs)
        if not is_locked:
            findings.append(
                _make_finding(
                    rule,
                    vpc.address,
                    "FAIL",
                    resolve_env_context(vpc, plan_ctx),
                    "VPC does not declare an empty 'aws_default_security_group' resource; AWS default SG remains open (default intra-SG ingress & unrestricted egress).",
                    vpc.type,
                )
            )

    if not findings:
        checked = ", ".join(r.address for r in [*default_sgs, *vpcs]) or "none"
        findings.append(
            _make_finding(
                rule,
                checked,
                "PASS",
                _env_for_plan(plan_ctx),
                "Every VPC declares a locked 'aws_default_security_group' with empty ingress and egress rules.",
            )
        )
    return findings


# ---------------------------------------------------------------------------
# Domain 4: Logging & Monitoring (LOG-01 .. LOG-04)
# ---------------------------------------------------------------------------


def check_log_01(rule: RuleDefinition, plan_ctx: PlanContext) -> list[dict[str, Any]]:
    """LOG-01: S3 data bucket does not enable Server Access Logging to a dedicated log bucket."""
    buckets = _resources_of_type(plan_ctx, "aws_s3_bucket")
    logging_resources = _resources_of_type(plan_ctx, "aws_s3_bucket_logging")

    logging_by_source: dict[str, tuple[NormalizedResource, str | None]] = {}
    log_target_identifiers: set[str] = set()

    for lres in logging_resources:
        src_addr = _resolve_bucket_address(lres, plan_ctx, ref_attr="bucket")
        tgt_addr = _resolve_bucket_address(lres, plan_ctx, ref_attr="target_bucket")
        if src_addr:
            logging_by_source[src_addr] = (lres, tgt_addr)
        if tgt_addr and tgt_addr != src_addr:
            log_target_identifiers.add(tgt_addr)

    findings: list[dict[str, Any]] = []
    exempt_notes: list[str] = []

    for bucket in buckets:
        tags = extract_resource_tags(bucket)
        role_tag = tags.get("Role", "").strip().lower()
        bucket_name = str(bucket.values.get("bucket") or "")
        is_log_target = (
            bucket.address in log_target_identifiers
            or (bucket_name and bucket_name in log_target_identifiers)
        )
        if role_tag == "log-archive" or is_log_target:
            exempt_notes.append(f"{bucket.address} (exempt log-archive target)")
            continue

        entry = logging_by_source.get(bucket.address)
        if entry is None:
            findings.append(
                _make_finding(
                    rule,
                    bucket.address,
                    "FAIL",
                    resolve_env_context(bucket, plan_ctx),
                    "Data S3 bucket has no 'aws_s3_bucket_logging' configuration pointing to a dedicated log archive bucket.",
                    bucket.type,
                )
            )
            continue

        _, tgt_addr = entry
        if not tgt_addr or tgt_addr == bucket.address or (bucket_name and tgt_addr == bucket_name):
            findings.append(
                _make_finding(
                    rule,
                    bucket.address,
                    "FAIL",
                    resolve_env_context(bucket, plan_ctx),
                    "S3 bucket logging 'target_bucket' is empty or points to itself.",
                    bucket.type,
                )
            )

    if not findings:
        checked = ", ".join(b.address for b in buckets) or "none"
        note = f" Exempt: {', '.join(exempt_notes)}." if exempt_notes else ""
        findings.append(
            _make_finding(
                rule,
                checked,
                "PASS",
                _env_for_plan(plan_ctx),
                f"All S3 data buckets enable Server Access Logging to a dedicated target bucket.{note}",
            )
        )
    return findings


def check_log_02(rule: RuleDefinition, plan_ctx: PlanContext) -> list[dict[str, Any]]:
    """LOG-02: CloudWatch Log Group does not set a minimum retention period (>= 90 days)."""
    log_groups = _resources_of_type(plan_ctx, "aws_cloudwatch_log_group")
    if not log_groups:
        return [
            _make_finding(
                rule,
                "aws_cloudwatch_log_group",
                "FAIL",
                _env_for_plan(plan_ctx),
                "No 'aws_cloudwatch_log_group' resource found in configuration.",
            )
        ]

    findings: list[dict[str, Any]] = []
    for lg in log_groups:
        ret = lg.values.get("retention_in_days")
        if not isinstance(ret, int) or ret < 90:
            findings.append(
                _make_finding(
                    rule,
                    lg.address,
                    "FAIL",
                    resolve_env_context(lg, plan_ctx),
                    f"CloudWatch Log Group retention_in_days={ret!r} is missing or < 90 days.",
                    lg.type,
                )
            )

    if not findings:
        return [
            _make_finding(
                rule,
                ", ".join(lg.address for lg in log_groups),
                "PASS",
                resolve_env_context(log_groups[0], plan_ctx),
                "All CloudWatch Log Groups enforce retention_in_days >= 90.",
                log_groups[0].type,
            )
        ]
    return findings


def check_log_03(rule: RuleDefinition, plan_ctx: PlanContext) -> list[dict[str, Any]]:
    """LOG-03: CloudWatch Log Group is not encrypted with a KMS key (with rotation enabled)."""
    log_groups = _resources_of_type(plan_ctx, "aws_cloudwatch_log_group")
    if not log_groups:
        return [
            _make_finding(
                rule,
                "aws_cloudwatch_log_group",
                "FAIL",
                _env_for_plan(plan_ctx),
                "No 'aws_cloudwatch_log_group' resource found for KMS encryption verification.",
            )
        ]

    kms_keys = _resources_of_type(plan_ctx, "aws_kms_key")
    kms_by_addr = {k.address: k for k in kms_keys}
    findings: list[dict[str, Any]] = []

    for lg in log_groups:
        kms_refs = [r for r in lg.references.get("kms_key_id", []) if r.startswith("aws_kms_key.")]
        kms_val = lg.values.get("kms_key_id")
        has_kms_ref = bool(kms_refs) or (isinstance(kms_val, str) and bool(kms_val.strip()))

        if not has_kms_ref:
            findings.append(
                _make_finding(
                    rule,
                    lg.address,
                    "FAIL",
                    resolve_env_context(lg, plan_ctx),
                    "CloudWatch Log Group does not configure 'kms_key_id' encryption.",
                    lg.type,
                )
            )
            continue

        # Check rotation on referenced KMS key if present in plan
        matched_key: NormalizedResource | None = None
        for ref_addr in kms_refs:
            if ref_addr in kms_by_addr:
                matched_key = kms_by_addr[ref_addr]
                break
        if matched_key is None and isinstance(kms_val, str):
            for k in kms_keys:
                if kms_val in (k.address, k.values.get("arn"), k.values.get("key_id"), k.values.get("id")):
                    matched_key = k
                    break

        if matched_key is not None and matched_key.values.get("enable_key_rotation") is not True:
            findings.append(
                _make_finding(
                    rule,
                    lg.address,
                    "FAIL",
                    resolve_env_context(lg, plan_ctx),
                    f"Referenced KMS key '{matched_key.address}' does not have enable_key_rotation = true.",
                    lg.type,
                )
            )

    if not findings:
        return [
            _make_finding(
                rule,
                ", ".join(lg.address for lg in log_groups),
                "PASS",
                resolve_env_context(log_groups[0], plan_ctx),
                "All CloudWatch Log Groups are encrypted with a rotation-enabled KMS key.",
                log_groups[0].type,
            )
        ]
    return findings


def check_log_04(rule: RuleDefinition, plan_ctx: PlanContext) -> list[dict[str, Any]]:
    """LOG-04: Missing CloudWatch security metric filter and alarm for critical IAM/SG changes."""
    metric_filters = _resources_of_type(plan_ctx, "aws_cloudwatch_log_metric_filter")
    alarms = _resources_of_type(plan_ctx, "aws_cloudwatch_metric_alarm")

    security_metrics: set[tuple[str, str]] = set()
    security_filter_addrs: set[str] = set()

    for mf in metric_filters:
        pattern = str(mf.values.get("pattern") or "").strip().lower()
        if not pattern or not any(kw in pattern for kw in SECURITY_FILTER_KEYWORDS):
            continue
        security_filter_addrs.add(mf.address)
        for mt in _as_list(mf.values.get("metric_transformation")):
            if isinstance(mt, dict):
                m_name = str(mt.get("name") or "").strip()
                m_ns = str(mt.get("namespace") or "").strip()
                if m_name:
                    security_metrics.add((m_name, m_ns))

    valid_alarms: list[NormalizedResource] = []
    for alarm in alarms:
        if alarm.values.get("actions_enabled") is not True:
            continue
        has_action = bool(_as_list(alarm.values.get("alarm_actions"))) or bool(
            alarm.references.get("alarm_actions")
        )
        if not has_action:
            continue

        alarm_metric = str(alarm.values.get("metric_name") or "").strip()
        alarm_ns = str(alarm.values.get("namespace") or "").strip()
        ref_matches_filter = any(
            ref in security_filter_addrs
            for ref in (
                alarm.references.get("metric_name", []) + alarm.references.get("namespace", [])
            )
        )
        metric_matches = (alarm_metric, alarm_ns) in security_metrics or any(
            m_name == alarm_metric and (not alarm_ns or m_ns == alarm_ns)
            for m_name, m_ns in security_metrics
        )
        if ref_matches_filter or metric_matches:
            valid_alarms.append(alarm)

    if security_filter_addrs and valid_alarms:
        addrs = ", ".join([*sorted(security_filter_addrs), *(a.address for a in valid_alarms)])
        return [
            _make_finding(
                rule,
                addrs,
                "PASS",
                resolve_env_context(valid_alarms[0], plan_ctx),
                "Security metric filter(s) and active CloudWatch alarm(s) with notification actions are configured.",
                valid_alarms[0].type,
            )
        ]

    if not metric_filters or not security_filter_addrs:
        reason = "No 'aws_cloudwatch_log_metric_filter' monitoring security policy/IAM/SG events found."
    elif not alarms:
        reason = "Security metric filter exists, but no 'aws_cloudwatch_metric_alarm' is configured."
    else:
        reason = "CloudWatch alarm is missing actions_enabled=true, alarm_actions (SNS), or link to security metric filter."

    return [
        _make_finding(
            rule,
            "aws_cloudwatch_log_metric_filter / aws_cloudwatch_metric_alarm",
            "FAIL",
            _env_for_plan(plan_ctx),
            reason,
        )
    ]


RULE_EVALUATORS: dict[str, Callable[[RuleDefinition, PlanContext], list[dict[str, Any]]]] = {
    "IAM-01": check_iam_01,
    "IAM-02": check_iam_02,
    "IAM-03": check_iam_03,
    "IAM-04": check_iam_04,
    "IAM-05": check_iam_05,
    "STG-01": check_stg_01,
    "STG-02": check_stg_02,
    "STG-03": check_stg_03,
    "STG-04": check_stg_04,
    "STG-05": check_stg_05,
    "NET-01": check_net_01,
    "NET-02": check_net_02,
    "NET-03": check_net_03,
    "NET-04": check_net_04,
    "LOG-01": check_log_01,
    "LOG-02": check_log_02,
    "LOG-03": check_log_03,
    "LOG-04": check_log_04,
}


def evaluate_all_rules(
    rules_config: RulesConfig,
    plan_ctx: PlanContext,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Evaluate all 18 rules against the normalized plan context.

    Returns (rule_results, findings):
      - rule_results: 18 per-rule summary records
      - findings: all individual PASS/FAIL finding dicts
    """
    rule_results: list[dict[str, Any]] = []
    all_findings: list[dict[str, Any]] = []

    for rule in rules_config.rules:
        evaluator = RULE_EVALUATORS.get(rule.id)
        if evaluator is None:
            raise NotImplementedError(f"No evaluator implemented for rule '{rule.id}'.")

        rule_findings = evaluator(rule, plan_ctx)
        failed = [f for f in rule_findings if f["status"] == "FAIL"]
        status = "FAIL" if failed else "PASS"
        violating_resources = [f["resource_address"] for f in failed]

        rule_results.append(
            {
                "rule_id": rule.id,
                "title": rule.title,
                "domain": rule.domain,
                "asset_group": classify_asset_group(rule.resource_type[0], rule.domain),
                "severity": rule.severity,
                "base_weight": rule.base_weight,
                "status": status,
                "violating_count": len(failed),
                "violating_resources": violating_resources,
                "evidence": "; ".join(f["evidence"] for f in (failed if failed else rule_findings)),
                "remediation": rule.remediation,
            }
        )
        all_findings.extend(rule_findings)

    return rule_results, all_findings
