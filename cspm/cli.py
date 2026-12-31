"""Command-line interface for Mini-CSPM static IaC scanner."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from typing import Any, Callable

from cspm.inventory import build_asset_inventory
from cspm.live_scanner import (
    DEFAULT_LOCALSTACK_ENDPOINT,
    DEFAULT_REGION,
    LIVE_LIMITATIONS_NOTE,
    collect_live_context,
)
from cspm.loader import load_rules, load_terraform_plan
from cspm.reporter import (
    build_report_payload,
    write_comparison_report,
    write_drift_report,
    write_html_report,
    write_json_report,
    write_markdown_report,
)
from cspm.rules_engine import evaluate_all_rules
from cspm.scorer import score_evaluation


def _derive_prefix(plan_path: str, prefix: str | None) -> str:
    if prefix:
        return prefix
    stem = Path(plan_path).stem
    if stem.endswith("_tfplan"):
        return stem[: -len("_tfplan")]
    return stem


def run_scan(
    plan_path: str,
    rules_path: str,
    tf_dir: str | None,
    out_dir: str,
    prefix: str | None,
    formats: list[str],
) -> dict[str, Path]:
    """Execute full static CSPM scan pipeline and write requested output formats."""
    rules_cfg = load_rules(rules_path)
    plan_ctx = load_terraform_plan(plan_path, tf_dir=tf_dir)
    inventory = build_asset_inventory(plan_ctx)
    rule_results, findings = evaluate_all_rules(rules_cfg, plan_ctx)
    summary, enriched_rule_results = score_evaluation(rules_cfg, rule_results)
    payload = build_report_payload(
        rules_config=rules_cfg,
        plan_ctx=plan_ctx,
        inventory=inventory,
        summary=summary,
        rule_results=enriched_rule_results,
        findings=findings,
    )

    out_prefix = _derive_prefix(plan_path, prefix)
    out_root = Path(out_dir)
    written: dict[str, Path] = {}

    if "json" in formats:
        written["json"] = write_json_report(payload, out_root / f"{out_prefix}_scan.json")
    if "md" in formats:
        written["md"] = write_markdown_report(payload, out_root / f"{out_prefix}_report.md")
    if "html" in formats:
        written["html"] = write_html_report(payload, out_root / f"{out_prefix}_report.html")

    print(
        f"[Mini-CSPM] Plan='{plan_path}' | Score={summary['posture_score']:.2f}/100 "
        f"(Grade {summary['grade']}) | RawPenalty={summary['raw_penalty']:.2f} | "
        f"Passed={summary['pass_ratio']}"
    )
    for fmt, path in written.items():
        print(f"  -> {fmt.upper()}: {path}")
    return written


def run_live_scan(
    endpoint_url: str,
    rules_path: str,
    out_dir: str,
    prefix: str,
    formats: list[str],
    region: str = DEFAULT_REGION,
    allow_non_local: bool = False,
    client_factory: Callable[[str], Any] | None = None,
) -> dict[str, Path]:
    """Execute live read-only CSPM scan against LocalStack and write requested reports."""
    rules_cfg = load_rules(rules_path)
    live_res = collect_live_context(
        endpoint_url=endpoint_url,
        region=region,
        allow_non_local=allow_non_local,
        client_factory=client_factory,
    )
    plan_ctx = live_res.plan_context
    inventory = build_asset_inventory(plan_ctx)
    rule_results, findings = evaluate_all_rules(rules_cfg, plan_ctx)
    summary, enriched_rule_results = score_evaluation(rules_cfg, rule_results)
    payload = build_report_payload(
        rules_config=rules_cfg,
        plan_ctx=plan_ctx,
        inventory=inventory,
        summary=summary,
        rule_results=enriched_rule_results,
        findings=findings,
        scan_mode="live_localstack",
        endpoint_url=live_res.endpoint_url,
        region=live_res.region,
        skipped_platform_resources=live_res.skipped_platform_resources,
        limitations_note=LIVE_LIMITATIONS_NOTE,
    )

    out_root = Path(out_dir)
    written: dict[str, Path] = {}
    if "json" in formats:
        written["json"] = write_json_report(payload, out_root / f"{prefix}_scan.json")
    if "md" in formats:
        written["md"] = write_markdown_report(payload, out_root / f"{prefix}_report.md")
    if "html" in formats:
        written["html"] = write_html_report(payload, out_root / f"{prefix}_report.html")

    print(
        f"[Mini-CSPM Live] Endpoint='{live_res.endpoint_url}' | Score={summary['posture_score']:.2f}/100 "
        f"(Grade {summary['grade']}) | RawPenalty={summary['raw_penalty']:.2f} | "
        f"Passed={summary['pass_ratio']} | SkippedPlatform={len(live_res.skipped_platform_resources)}"
    )
    for fmt, path in written.items():
        print(f"  -> {fmt.upper()}: {path}")
    return written


def build_parser() -> argparse.ArgumentParser:
    """Construct CLI argument parser for scan and compare subcommands."""
    parser = argparse.ArgumentParser(
        prog="python -m cspm.cli",
        description="Mini-CSPM: Static Terraform IaC Security Posture Scanner",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_p = subparsers.add_parser("scan", help="Scan a Terraform plan JSON against CSPM rules")
    scan_p.add_argument("--plan", required=True, help="Path to Terraform plan JSON file")
    scan_p.add_argument("--tf-dir", default=None, help="Optional path to .tf source directory")
    scan_p.add_argument("--rules", default="rules/rules.yaml", help="Path to rules YAML file")
    scan_p.add_argument("--out-dir", default="evidence", help="Output directory for reports")
    scan_p.add_argument("--prefix", default=None, help="Output filename prefix (e.g. v1, v2)")
    scan_p.add_argument(
        "--format",
        default="json,md",
        help="Comma-separated output formats from: json, md, html (default: json,md)",
    )

    cmp_p = subparsers.add_parser("compare", help="Compare before/after scan JSON reports")
    cmp_p.add_argument("--before", required=True, help="Path to baseline/before scan JSON")
    cmp_p.add_argument("--after", required=True, help="Path to hardened/after scan JSON")
    cmp_p.add_argument("--out", required=True, help="Output path for comparison Markdown report")

    live_p = subparsers.add_parser("live-scan", help="Scan live LocalStack runtime state via boto3")
    live_p.add_argument(
        "--endpoint",
        default=DEFAULT_LOCALSTACK_ENDPOINT,
        help=f"LocalStack endpoint URL (default: {DEFAULT_LOCALSTACK_ENDPOINT})",
    )
    live_p.add_argument("--region", default=DEFAULT_REGION, help=f"AWS region (default: {DEFAULT_REGION})")
    live_p.add_argument("--rules", default="rules/rules.yaml", help="Path to rules YAML file")
    live_p.add_argument("--out-dir", default="evidence", help="Output directory for reports")
    live_p.add_argument("--prefix", default="live", help="Output filename prefix (default: live)")
    live_p.add_argument(
        "--format",
        default="json,md,html",
        help="Comma-separated output formats from: json, md, html (default: json,md,html)",
    )
    live_p.add_argument(
        "--allow-non-local-endpoint",
        action="store_true",
        help="Explicitly override local-only endpoint safety guard (disabled by default)",
    )

    drift_p = subparsers.add_parser("drift", help="Generate drift report comparing baseline vs current scan JSON")
    drift_p.add_argument("--baseline", required=True, help="Path to baseline scan JSON")
    drift_p.add_argument("--current", required=True, help="Path to current scan JSON")
    drift_p.add_argument("--out", required=True, help="Output path for drift Markdown report")

    return parser


def _parse_formats(parser: argparse.ArgumentParser, raw_format: str) -> list[str]:
    formats = [f.strip().lower() for f in raw_format.split(",") if f.strip()]
    valid_formats = {"json", "md", "html"}
    invalid = [f for f in formats if f not in valid_formats]
    if invalid or not formats:
        parser.error(f"Invalid --format value(s): {invalid}. Allowed: json, md, html")
    return formats


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint returning process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "scan":
            formats = _parse_formats(parser, args.format)
            run_scan(
                plan_path=args.plan,
                rules_path=args.rules,
                tf_dir=args.tf_dir,
                out_dir=args.out_dir,
                prefix=args.prefix,
                formats=formats,
            )
            return 0

        if args.command == "live-scan":
            formats = _parse_formats(parser, args.format)
            run_live_scan(
                endpoint_url=args.endpoint,
                rules_path=args.rules,
                out_dir=args.out_dir,
                prefix=args.prefix,
                formats=formats,
                region=args.region,
                allow_non_local=args.allow_non_local_endpoint,
            )
            return 0

        if args.command == "compare":
            out_file = write_comparison_report(args.before, args.after, args.out)
            print(f"[Mini-CSPM] Comparison report written to: {out_file}")
            return 0

        if args.command == "drift":
            out_file = write_drift_report(args.baseline, args.current, args.out)
            print(f"[Mini-CSPM] Drift report written to: {out_file}")
            return 0
    except (FileNotFoundError, ValueError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
