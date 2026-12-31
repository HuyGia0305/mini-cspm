"""Load and normalize ruleset YAML, Terraform plan JSON, and optional .tf sources."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

VALID_SEVERITIES = ("Critical", "High", "Medium", "Low")
REQUIRED_RULE_FIELDS = (
    "id",
    "domain",
    "title",
    "severity",
    "resource_type",
    "description",
    "check_logic",
    "remediation",
)


@dataclass(frozen=True)
class RuleDefinition:
    """Validated security rule specification loaded from rules.yaml."""

    id: str
    domain: str
    title: str
    severity: str
    base_weight: float
    resource_type: list[str]
    description: str
    check_logic: str
    remediation: str
    reference: dict[str, Any] = field(default_factory=dict)
    localstack_support: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class RulesConfig:
    """Validated ruleset metadata, scoring configuration, and ordered rules."""

    metadata: dict[str, Any]
    scoring: dict[str, Any]
    rules: list[RuleDefinition]


@dataclass
class NormalizedResource:
    """Canonical representation of a Terraform managed resource."""

    address: str
    type: str
    name: str
    mode: str = "managed"
    values: dict[str, Any] = field(default_factory=dict)
    after_unknown: dict[str, Any] = field(default_factory=dict)
    references: dict[str, list[str]] = field(default_factory=dict)
    module_address: str = ""


@dataclass(frozen=True)
class TfSourceFile:
    """Raw Terraform HCL source file loaded for static analysis."""

    path: str
    rel_path: str
    content: str


@dataclass
class PlanContext:
    """Normalized Terraform plan and optional HCL source context."""

    plan_path: str
    format_version: str
    terraform_version: str
    variables: dict[str, Any]
    provider_configs: dict[str, Any]
    resources: list[NormalizedResource]
    resources_by_address: dict[str, NormalizedResource]
    tf_dir: str | None = None
    tf_sources: list[TfSourceFile] = field(default_factory=list)


def _read_utf8_text(path: Path) -> str:
    """Read a text file strictly as UTF-8, raising ValueError on decode issues."""
    if not path.exists():
        raise FileNotFoundError(f"File not found: {path}")
    if not path.is_file():
        raise ValueError(f"Expected a file path, got: {path}")
    try:
        return path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"File '{path}' is not valid UTF-8: {exc}") from exc


def load_rules(rules_path: str | Path) -> RulesConfig:
    """Load and validate rules/rules.yaml schema, rule IDs, severities, and weights."""
    path = Path(rules_path)
    raw_text = _read_utf8_text(path)
    try:
        data = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        raise ValueError(f"Invalid YAML syntax in '{path}': {exc}") from exc

    if not isinstance(data, dict):
        raise ValueError(f"Rules file '{path}' must contain a top-level mapping.")

    for section in ("metadata", "scoring", "rules"):
        if section not in data:
            raise ValueError(f"Rules file '{path}' missing required top-level key: '{section}'.")

    metadata = data["metadata"]
    scoring = data["scoring"]
    raw_rules = data["rules"]

    if not isinstance(metadata, dict) or not isinstance(scoring, dict) or not isinstance(raw_rules, list):
        raise ValueError("Invalid types for 'metadata', 'scoring', or 'rules' in rules YAML.")

    severity_weights = scoring.get("severity_weights")
    if not isinstance(severity_weights, dict):
        raise ValueError("Missing or invalid 'scoring.severity_weights' mapping.")
    for sev in VALID_SEVERITIES:
        if sev not in severity_weights or not isinstance(severity_weights[sev], (int, float)):
            raise ValueError(f"Missing or non-numeric weight for severity '{sev}'.")

    allowed_domains = set(metadata.get("domains", []))
    if not allowed_domains:
        raise ValueError("Missing 'metadata.domains' list in rules YAML.")

    rules: list[RuleDefinition] = []
    seen_ids: set[str] = set()
    for idx, item in enumerate(raw_rules):
        if not isinstance(item, dict):
            raise ValueError(f"Rule entry at index {idx} must be a mapping.")
        for req_field in REQUIRED_RULE_FIELDS:
            if req_field not in item or item[req_field] in (None, ""):
                raise ValueError(f"Rule at index {idx} missing required field '{req_field}'.")

        rule_id = str(item["id"]).strip()
        if rule_id in seen_ids:
            raise ValueError(f"Duplicate rule ID '{rule_id}' in '{path}'.")
        seen_ids.add(rule_id)

        domain = str(item["domain"]).strip()
        if domain not in allowed_domains:
            raise ValueError(f"Rule '{rule_id}' has unknown domain '{domain}'. Expected one of {sorted(allowed_domains)}.")

        severity = str(item["severity"]).strip()
        if severity not in severity_weights:
            raise ValueError(f"Rule '{rule_id}' has invalid severity '{severity}'.")

        resource_type = item["resource_type"]
        if isinstance(resource_type, str):
            resource_types = [resource_type]
        elif isinstance(resource_type, list) and all(isinstance(rt, str) for rt in resource_type):
            resource_types = list(resource_type)
        else:
            raise ValueError(f"Rule '{rule_id}' field 'resource_type' must be a list of strings.")

        rules.append(
            RuleDefinition(
                id=rule_id,
                domain=domain,
                title=str(item["title"]).strip(),
                severity=severity,
                base_weight=float(severity_weights[severity]),
                resource_type=resource_types,
                description=str(item["description"]).strip(),
                check_logic=str(item["check_logic"]).strip(),
                remediation=str(item["remediation"]).strip(),
                reference=item.get("reference") if isinstance(item.get("reference"), dict) else {},
                localstack_support=(
                    item.get("localstack_support")
                    if isinstance(item.get("localstack_support"), dict)
                    else {}
                ),
            )
        )

    expected_total = metadata.get("total_rules")
    if isinstance(expected_total, int) and len(rules) != expected_total:
        raise ValueError(
            f"Rules count mismatch: metadata.total_rules={expected_total}, found {len(rules)} rules."
        )

    return RulesConfig(metadata=metadata, scoring=scoring, rules=rules)


def _extract_resource_ref_addresses(raw_refs: list[Any], module_prefix: str = "") -> list[str]:
    """Extract canonical resource addresses (type.name) from Terraform reference strings."""
    addresses: list[str] = []
    seen: set[str] = set()
    for ref in raw_refs:
        if not isinstance(ref, str):
            continue
        if ref.startswith(("var.", "local.", "data.", "path.", "terraform.", "each.", "self.")):
            continue
        parts = ref.split(".")
        # Standard resource reference in Terraform JSON: ["aws_s3_bucket.app_data.id", "aws_s3_bucket.app_data"]
        if len(parts) >= 2 and not parts[0].startswith("module"):
            addr = f"{parts[0]}.{parts[1]}"
            if module_prefix:
                addr = f"{module_prefix}.{addr}"
            if addr not in seen:
                seen.add(addr)
                addresses.append(addr)
        elif len(parts) >= 4 and parts[0] == "module":
            # Walk module.<mod_name>.<res_type>.<res_name>
            idx = 0
            while idx + 1 < len(parts) and parts[idx] == "module":
                idx += 2
            if idx + 1 < len(parts):
                addr = ".".join(parts[: idx + 2])
                if addr not in seen:
                    seen.add(addr)
                    addresses.append(addr)
    return addresses


def _collect_expressions(
    expr_node: Any,
    prefix: str,
    refs_out: dict[str, list[str]],
    constants_out: dict[str, Any],
    module_prefix: str = "",
) -> None:
    """Recursively collect resource references and constant values from configuration expressions."""
    if isinstance(expr_node, dict):
        if "references" in expr_node and isinstance(expr_node["references"], list):
            extracted = _extract_resource_ref_addresses(expr_node["references"], module_prefix)
            if extracted and prefix:
                existing = refs_out.setdefault(prefix, [])
                for addr in extracted:
                    if addr not in existing:
                        existing.append(addr)
        if "constant_value" in expr_node and prefix:
            constants_out[prefix] = expr_node["constant_value"]

        for key, val in expr_node.items():
            if key in ("references", "constant_value"):
                continue
            next_prefix = f"{prefix}.{key}" if prefix else key
            _collect_expressions(val, next_prefix, refs_out, constants_out, module_prefix)
    elif isinstance(expr_node, list):
        for item in expr_node:
            _collect_expressions(item, prefix, refs_out, constants_out, module_prefix)


def _walk_planned_module(
    module_obj: dict[str, Any],
    out: dict[str, dict[str, Any]],
    module_prefix: str = "",
) -> None:
    """Recursively collect resources from planned_values root/child modules."""
    for res in module_obj.get("resources", []) or []:
        if not isinstance(res, dict) or not res.get("address"):
            continue
        addr = res["address"]
        out[addr] = {
            "address": addr,
            "type": res.get("type", ""),
            "name": res.get("name", ""),
            "mode": res.get("mode", "managed"),
            "values": dict(res.get("values") or {}),
            "module_address": module_prefix,
        }
    for child in module_obj.get("child_modules", []) or []:
        if isinstance(child, dict):
            child_addr = child.get("address", "")
            _walk_planned_module(child, out, child_addr)


def _walk_config_module(
    module_obj: dict[str, Any],
    refs_by_addr: dict[str, dict[str, list[str]]],
    constants_by_addr: dict[str, dict[str, Any]],
    module_prefix: str = "",
) -> None:
    """Recursively collect configuration expressions from configuration root/child modules."""
    for res in module_obj.get("resources", []) or []:
        if not isinstance(res, dict) or not res.get("address"):
            continue
        addr = res["address"]
        if module_prefix and not addr.startswith(f"{module_prefix}."):
            addr = f"{module_prefix}.{addr}"
        expressions = res.get("expressions") or {}
        if isinstance(expressions, dict):
            refs_out: dict[str, list[str]] = {}
            constants_out: dict[str, Any] = {}
            _collect_expressions(expressions, "", refs_out, constants_out, module_prefix)
            refs_by_addr[addr] = refs_out
            constants_by_addr[addr] = constants_out

    module_calls = module_obj.get("module_calls") or {}
    if isinstance(module_calls, dict):
        for mod_name, mod_call in module_calls.items():
            if isinstance(mod_call, dict) and isinstance(mod_call.get("module"), dict):
                next_prefix = f"{module_prefix}.module.{mod_name}" if module_prefix else f"module.{mod_name}"
                _walk_config_module(mod_call["module"], refs_by_addr, constants_by_addr, next_prefix)


# ---------------------------------------------------------------------------
# Lightweight HCL parser for extracting jsonencode(...) policies from .tf files
# ---------------------------------------------------------------------------

class _HclParser:
    """Minimal recursive-descent parser for HCL expressions inside jsonencode(...)."""

    def __init__(self, text: str, variables: dict[str, Any], bucket_names: dict[str, str]) -> None:
        self.text = text
        self.length = len(text)
        self.pos = 0
        self.variables = variables
        self.bucket_names = bucket_names

    def _skip_ws_and_comments(self) -> None:
        while self.pos < self.length:
            ch = self.text[self.pos]
            if ch in " \t\r\n,":
                self.pos += 1
            elif ch == "#":
                newline = self.text.find("\n", self.pos)
                self.pos = self.length if newline == -1 else newline + 1
            elif self.text.startswith("//", self.pos):
                newline = self.text.find("\n", self.pos)
                self.pos = self.length if newline == -1 else newline + 1
            elif self.text.startswith("/*", self.pos):
                end = self.text.find("*/", self.pos + 2)
                self.pos = self.length if end == -1 else end + 2
            else:
                break

    def _resolve_ref(self, ref: str) -> str:
        if ref.startswith("var."):
            var_name = ref[4:]
            if var_name in self.variables and self.variables[var_name] is not None:
                return str(self.variables[var_name])
        parts = ref.split(".")
        if len(parts) >= 3 and parts[0] == "aws_s3_bucket" and parts[2] == "arn":
            addr = f"{parts[0]}.{parts[1]}"
            bucket_name = self.bucket_names.get(addr, f"ref-{parts[1]}")
            return f"arn:aws:s3:::{bucket_name}"
        return f"${{{ref}}}"

    def _parse_string(self) -> str:
        assert self.text[self.pos] == '"'
        self.pos += 1
        out: list[str] = []
        while self.pos < self.length:
            ch = self.text[self.pos]
            if ch == "\\" and self.pos + 1 < self.length:
                nxt = self.text[self.pos + 1]
                escapes = {"n": "\n", "t": "\t", "r": "\r", '"': '"', "\\": "\\"}
                out.append(escapes.get(nxt, nxt))
                self.pos += 2
            elif ch == '"':
                self.pos += 1
                return "".join(out)
            elif self.text.startswith("${", self.pos):
                end = self.text.find("}", self.pos + 2)
                if end == -1:
                    out.append(ch)
                    self.pos += 1
                else:
                    expr = self.text[self.pos + 2 : end].strip()
                    out.append(self._resolve_ref(expr))
                    self.pos = end + 1
            else:
                out.append(ch)
                self.pos += 1
        return "".join(out)

    def _parse_identifier(self) -> str:
        start = self.pos
        while self.pos < self.length and (self.text[self.pos].isalnum() or self.text[self.pos] in "._-"):
            self.pos += 1
        return self.text[start : self.pos]

    def parse_value(self) -> Any:
        self._skip_ws_and_comments()
        if self.pos >= self.length:
            return None
        ch = self.text[self.pos]
        if ch == "{":
            return self._parse_object()
        if ch == "[":
            return self._parse_list()
        if ch == '"':
            return self._parse_string()
        token = self._parse_identifier()
        if token == "true":
            return True
        if token == "false":
            return False
        if token == "null":
            return None
        if re.fullmatch(r"-?\d+", token):
            return int(token)
        if re.fullmatch(r"-?\d+\.\d+", token):
            return float(token)
        return self._resolve_ref(token)

    def _parse_list(self) -> list[Any]:
        assert self.text[self.pos] == "["
        self.pos += 1
        items: list[Any] = []
        while self.pos < self.length:
            self._skip_ws_and_comments()
            if self.pos < self.length and self.text[self.pos] == "]":
                self.pos += 1
                return items
            items.append(self.parse_value())
        return items

    def _parse_object(self) -> dict[str, Any]:
        assert self.text[self.pos] == "{"
        self.pos += 1
        obj: dict[str, Any] = {}
        while self.pos < self.length:
            self._skip_ws_and_comments()
            if self.pos >= self.length:
                break
            if self.text[self.pos] == "}":
                self.pos += 1
                return obj
            if self.text[self.pos] == '"':
                key = self._parse_string()
            else:
                key = self._parse_identifier()
            self._skip_ws_and_comments()
            if self.pos < self.length and self.text[self.pos] in ("=", ":"):
                self.pos += 1
            val = self.parse_value()
            if key:
                obj[key] = val
        return obj


def _extract_balanced_block(text: str, open_idx: int, open_ch: str, close_ch: str) -> tuple[str, int]:
    """Extract substring inside balanced delimiters starting at open_idx."""
    depth = 0
    in_string = False
    escape = False
    i = open_idx
    n = len(text)
    while i < n:
        ch = text[i]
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
            elif ch == "#":
                nl = text.find("\n", i)
                i = n if nl == -1 else nl
            elif text.startswith("//", i):
                nl = text.find("\n", i)
                i = n if nl == -1 else nl
            elif ch == open_ch:
                depth += 1
            elif ch == close_ch:
                depth -= 1
                if depth == 0:
                    return text[open_idx + 1 : i], i + 1
        i += 1
    return text[open_idx + 1 :], n


def _extract_tf_policies(
    tf_sources: list[TfSourceFile],
    variables: dict[str, Any],
    bucket_names: dict[str, str],
) -> dict[str, dict[str, str]]:
    """Extract jsonencode(...) policy/assume_role_policy documents per resource address from .tf files."""
    policies: dict[str, dict[str, str]] = {}
    res_header_re = re.compile(r'resource\s+"([^"]+)"\s+"([^"]+)"\s*\{')
    jsonencode_re = re.compile(r"\b(policy|assume_role_policy)\s*=\s*jsonencode\s*\(")

    for src in tf_sources:
        for match in res_header_re.finditer(src.content):
            res_type, res_name = match.group(1), match.group(2)
            addr = f"{res_type}.{res_name}"
            brace_idx = match.end() - 1
            body, _ = _extract_balanced_block(src.content, brace_idx, "{", "}")
            for jmatch in jsonencode_re.finditer(body):
                attr_name = jmatch.group(1)
                paren_idx = jmatch.end() - 1
                inner, _ = _extract_balanced_block(body, paren_idx, "(", ")")
                parser = _HclParser(inner, variables, bucket_names)
                parsed = parser.parse_value()
                if isinstance(parsed, dict):
                    policies.setdefault(addr, {})[attr_name] = json.dumps(parsed)
    return policies


def _load_tf_directory(tf_dir: str | Path) -> list[TfSourceFile]:
    """Load all .tf files in tf_dir (excluding .terraform) strictly as UTF-8."""
    root = Path(tf_dir)
    if not root.exists() or not root.is_dir():
        raise ValueError(f"Terraform source directory not found or not a directory: {root}")

    sources: list[TfSourceFile] = []
    for tf_file in sorted(root.rglob("*.tf")):
        if ".terraform" in tf_file.parts:
            continue
        content = _read_utf8_text(tf_file)
        sources.append(
            TfSourceFile(
                path=str(tf_file),
                rel_path=tf_file.relative_to(root).as_posix(),
                content=content,
            )
        )
    return sources


def load_terraform_plan(
    plan_path: str | Path,
    tf_dir: str | Path | None = None,
) -> PlanContext:
    """Load Terraform plan JSON (UTF-8), validate required sections, and normalize resources."""
    path = Path(plan_path)
    raw_text = _read_utf8_text(path)
    try:
        plan_data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in Terraform plan '{path}': {exc}") from exc

    if not isinstance(plan_data, dict):
        raise ValueError(f"Terraform plan '{path}' root must be a JSON object.")

    if "planned_values" not in plan_data and "resource_changes" not in plan_data:
        raise ValueError(
            f"Terraform plan '{path}' missing required fields ('planned_values' or 'resource_changes')."
        )

    variables: dict[str, Any] = {}
    config_vars = (
        plan_data.get("configuration", {}).get("root_module", {}).get("variables", {})
        if isinstance(plan_data.get("configuration"), dict)
        else {}
    )
    if isinstance(config_vars, dict):
        for vname, vobj in config_vars.items():
            if isinstance(vobj, dict) and "default" in vobj:
                variables[vname] = vobj["default"]

    plan_vars = plan_data.get("variables") or {}
    if isinstance(plan_vars, dict):
        for vname, vobj in plan_vars.items():
            if isinstance(vobj, dict) and "value" in vobj:
                variables[vname] = vobj["value"]

    raw_resources: dict[str, dict[str, Any]] = {}
    planned_root = (plan_data.get("planned_values") or {}).get("root_module")
    if isinstance(planned_root, dict):
        _walk_planned_module(planned_root, raw_resources)

    after_unknown_by_addr: dict[str, dict[str, Any]] = {}
    for change_entry in plan_data.get("resource_changes") or []:
        if not isinstance(change_entry, dict) or not change_entry.get("address"):
            continue
        addr = change_entry["address"]
        change = change_entry.get("change") or {}
        actions = change.get("actions") or []
        if actions == ["delete"]:
            raw_resources.pop(addr, None)
            continue
        after_vals = change.get("after")
        after_unk = change.get("after_unknown")
        if isinstance(after_unk, dict):
            after_unknown_by_addr[addr] = after_unk
        if addr not in raw_resources:
            raw_resources[addr] = {
                "address": addr,
                "type": change_entry.get("type", ""),
                "name": change_entry.get("name", ""),
                "mode": change_entry.get("mode", "managed"),
                "values": dict(after_vals) if isinstance(after_vals, dict) else {},
                "module_address": change_entry.get("module_address", ""),
            }
        elif isinstance(after_vals, dict):
            for k, v in after_vals.items():
                if k not in raw_resources[addr]["values"] or raw_resources[addr]["values"][k] is None:
                    raw_resources[addr]["values"][k] = v

    refs_by_addr: dict[str, dict[str, list[str]]] = {}
    constants_by_addr: dict[str, dict[str, Any]] = {}
    config_root = (plan_data.get("configuration") or {}).get("root_module")
    if isinstance(config_root, dict):
        _walk_config_module(config_root, refs_by_addr, constants_by_addr)

    tf_sources: list[TfSourceFile] = []
    if tf_dir is not None:
        tf_sources = _load_tf_directory(tf_dir)

    bucket_names: dict[str, str] = {}
    for addr, item in raw_resources.items():
        if item.get("type") == "aws_s3_bucket":
            bname = item["values"].get("bucket")
            if isinstance(bname, str) and bname:
                bucket_names[addr] = bname

    tf_policies = _extract_tf_policies(tf_sources, variables, bucket_names) if tf_sources else {}

    normalized: list[NormalizedResource] = []
    by_address: dict[str, NormalizedResource] = {}
    for addr in sorted(raw_resources.keys()):
        item = raw_resources[addr]
        if item.get("mode", "managed") != "managed":
            continue
        values = dict(item["values"])
        for ckey, cval in constants_by_addr.get(addr, {}).items():
            if "." not in ckey and ckey not in values:
                values[ckey] = cval
        for pattr, pjson in tf_policies.get(addr, {}).items():
            if not values.get(pattr):
                values[pattr] = pjson

        res = NormalizedResource(
            address=addr,
            type=item["type"],
            name=item["name"],
            mode=item.get("mode", "managed"),
            values=values,
            after_unknown=after_unknown_by_addr.get(addr, {}),
            references=refs_by_addr.get(addr, {}),
            module_address=item.get("module_address", ""),
        )
        normalized.append(res)
        by_address[addr] = res

    provider_configs = (
        plan_data.get("configuration", {}).get("provider_config", {})
        if isinstance(plan_data.get("configuration"), dict)
        else {}
    )

    return PlanContext(
        plan_path=str(path),
        format_version=str(plan_data.get("format_version", "unknown")),
        terraform_version=str(plan_data.get("terraform_version", "unknown")),
        variables=variables,
        provider_configs=provider_configs if isinstance(provider_configs, dict) else {},
        resources=normalized,
        resources_by_address=by_address,
        tf_dir=str(tf_dir) if tf_dir is not None else None,
        tf_sources=tf_sources,
    )
