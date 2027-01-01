import argparse
import html
import json
from datetime import datetime
from pathlib import Path

# Trọng số điểm theo mức độ nghiêm trọng
WEIGHTS = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
}


def calculate_score(findings):
    if not findings:
        return 100.0

    total = 0
    passed = 0
    for item in findings:
        sev = item.get("severity", "LOW").upper()
        w = WEIGHTS.get(sev, 1)
        total += w
        if item.get("status", "").upper() == "PASS":
            passed += w

    return round((passed / total) * 100, 2)


def get_summary(findings):
    passed = 0
    failed = 0
    by_sev = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    by_cat = {}

    for item in findings:
        status = item.get("status", "").upper()
        sev = item.get("severity", "LOW").upper()
        cat = item.get("category", "OTHER").upper()

        if cat not in by_cat:
            by_cat[cat] = {"pass": 0, "fail": 0}

        if status == "PASS":
            passed += 1
            by_cat[cat]["pass"] += 1
        elif status == "FAIL":
            failed += 1
            by_cat[cat]["fail"] += 1
            if sev in by_sev:
                by_sev[sev] += 1

    return {
        "total": len(findings),
        "passed": passed,
        "failed": failed,
        "failed_by_severity": by_sev,
        "by_category": by_cat,
    }


def compare_drift(old_findings, new_findings):
    old_map = {(f["id"], f["resource"]): f for f in old_findings}
    new_map = {(f["id"], f["resource"]): f for f in new_findings}
    all_keys = sorted(set(old_map) | set(new_map))

    drift = []
    for key in all_keys:
        old = old_map.get(key)
        new = new_map.get(key)
        old_st = old["status"].upper() if old else "MISSING"
        new_st = new["status"].upper() if new else "MISSING"

        if old_st == new_st:
            continue

        if old_st == "PASS" and new_st == "FAIL":
            change = "REGRESSION"
        elif old_st == "FAIL" and new_st == "PASS":
            change = "RESOLVED"
        elif old_st == "MISSING" and new_st == "FAIL":
            change = "NEW_FAILURE"
        else:
            change = f"{old_st}_TO_{new_st}"

        info = new if new else old
        drift.append({
            "id": info["id"],
            "resource": info["resource"],
            "severity": info.get("severity", "LOW"),
            "previous": old_st,
            "current": new_st,
            "change": change,
        })

    return drift


def build_report(scan_data, baseline_data=None):
    findings = scan_data.get("findings", [])
    score = calculate_score(findings)
    summary = get_summary(findings)

    failed_list = [f for f in findings if f.get("status", "").upper() == "FAIL"]
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    failed_list.sort(key=lambda x: order.get(x.get("severity", "LOW").upper(), 9))

    drift = []
    old_score = None
    if baseline_data:
        old_findings = baseline_data.get("findings", [])
        old_score = calculate_score(old_findings)
        drift = compare_drift(old_findings, findings)

    return {
        "target": scan_data.get("target", "unknown"),
        "timestamp": scan_data.get("timestamp", datetime.now().isoformat()),
        "score": score,
        "baseline_score": old_score,
        "summary": summary,
        "failed_findings": failed_list,
        "drift": drift,
    }


def to_markdown(report):
    s = report["summary"]
    sev = s["failed_by_severity"]

    lines = [
        "# Mini-CSPM Security Report",
        f"- Target: `{report['target']}`",
        f"- Time: `{report['timestamp']}`",
        f"- Score: **{report['score']} / 100**",
    ]
    if report["baseline_score"] is not None:
        diff = round(report["score"] - report["baseline_score"], 2)
        lines.append(f"- Baseline: {report['baseline_score']} -> {report['score']} ({diff:+})")

    lines += [
        "",
        "## Summary",
        f"Total: {s['total']} | Pass: {s['passed']} | Fail: {s['failed']}",
        f"Critical: {sev['CRITICAL']} | High: {sev['HIGH']} | Medium: {sev['MEDIUM']} | Low: {sev['LOW']}",
        "",
        "## Failed Findings",
    ]

    if not report["failed_findings"]:
        lines.append("Khong co loi nao.")
    else:
        lines.append("| ID | Severity | Resource | Issue | Evidence | Remediation |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for f in report["failed_findings"]:
            lines.append(
                f"| {f['id']} | {f['severity']} | {f['resource']} | "
                f"{f['title']} | {f.get('evidence', '')} | {f.get('remediation', '')} |"
            )

    if report["drift"]:
        lines += [
            "",
            "## Drift",
            "| ID | Resource | Previous | Current | Change |",
            "| --- | --- | --- | --- | --- |",
        ]
        for d in report["drift"]:
            lines.append(
                f"| {d['id']} | {d['resource']} | {d['previous']} | {d['current']} | {d['change']} |"
            )

    return "\n".join(lines) + "\n"


def to_html(report):
    rows = ""
    for f in report["failed_findings"]:
        rows += (
            f"<tr><td>{html.escape(f['id'])}</td>"
            f"<td>{html.escape(f['severity'])}</td>"
            f"<td>{html.escape(f['resource'])}</td>"
            f"<td>{html.escape(f['title'])}</td>"
            f"<td>{html.escape(f.get('evidence', ''))}</td>"
            f"<td>{html.escape(f.get('remediation', ''))}</td></tr>"
        )
    if not rows:
        rows = "<tr><td colspan='6'>Khong co loi nao.</td></tr>"

    drift_html = ""
    if report["drift"]:
        d_rows = ""
        for d in report["drift"]:
            d_rows += (
                f"<tr><td>{html.escape(d['id'])}</td>"
                f"<td>{html.escape(d['resource'])}</td>"
                f"<td>{html.escape(d['previous'])}</td>"
                f"<td>{html.escape(d['current'])}</td>"
                f"<td>{html.escape(d['change'])}</td></tr>"
            )
        drift_html = (
            "<h2>Drift</h2>"
            "<table><tr><th>ID</th><th>Resource</th><th>Previous</th><th>Current</th><th>Change</th></tr>"
            + d_rows + "</table>"
        )

    s = report["summary"]
    return f"""<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="UTF-8">
<title>Mini-CSPM Report</title>
<style>
  body {{ font-family: Arial, sans-serif; margin: 20px; }}
  table {{ border-collapse: collapse; width: 100%; margin-top: 10px; }}
  th, td {{ border: 1px solid #ccc; padding: 6px 8px; text-align: left; }}
  th {{ background: #eee; }}
</style>
</head>
<body>
  <h1>Mini-CSPM Security Report</h1>
  <p><b>Target:</b> {html.escape(report['target'])} | <b>Score:</b> {report['score']} / 100</p>
  <p>Total: {s['total']} | Pass: {s['passed']} | Fail: {s['failed']}</p>
  <h2>Failed Findings</h2>
  <table>
    <tr><th>ID</th><th>Severity</th><th>Resource</th><th>Issue</th><th>Evidence</th><th>Remediation</th></tr>
    {rows}
  </table>
  {drift_html}
</body>
</html>
"""


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True)
    parser.add_argument("--baseline", default=None)
    parser.add_argument("--out-dir", default="evidence")
    parser.add_argument("--prefix", default="report")
    args = parser.parse_args()

    scan_data = json.loads(Path(args.input).read_text(encoding="utf-8"))
    baseline_data = None
    if args.baseline:
        baseline_data = json.loads(Path(args.baseline).read_text(encoding="utf-8"))

    report = build_report(scan_data, baseline_data)

    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / f"{args.prefix}.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    (out / f"{args.prefix}.md").write_text(to_markdown(report), encoding="utf-8")
    (out / f"{args.prefix}.html").write_text(to_html(report), encoding="utf-8")
    print(f"Da xuat bao cao vao thu muc {out}/ voi ten {args.prefix}.*")


if __name__ == "__main__":
    main()