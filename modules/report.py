"""Write a human-readable Markdown report for a secrets/static-analysis scan run."""

from collections import Counter
from pathlib import Path

SEVERITY_ORDER = ["critical", "high", "medium", "low"]


def _severity_counts(findings: list[dict]) -> Counter:
    return Counter(f.get("severity", "low") for f in findings)


def _format_finding_line(f: dict) -> str:
    sev = f.get("severity", "low").upper()
    if f["category"] == "secret-in-history":
        return (f"- **[{sev}]** {f['rule']} in `{f['file']}` "
                f"(commit `{f['commit']}`, {f['commit_date']}, {f['author']}) — `{f['evidence']}`")
    loc = f"{f['file']}:{f['line']}" if f.get("line") else f["file"]
    extra = f" — {f['description']}" if f.get("description") else f" — `{f.get('evidence', '')}`"
    return f"- **[{sev}]** {f['rule']} in `{loc}`{extra}"


def write_report(reports_dir: Path, current_run: dict, diff_result: dict | None) -> Path:
    target = current_run["target_label"]
    timestamp = current_run["timestamp"]
    report_path = reports_dir / f"{target}_{timestamp}.md"

    findings = current_run["findings"]
    counts = _severity_counts(findings)
    by_category = Counter(f["category"] for f in findings)

    lines = [
        f"# Secrets & Static Analysis Report — {current_run['target_path']}",
        f"_Run: {timestamp}_",
        "",
        "## Summary",
        f"- Total findings: {len(findings)}",
    ]
    for sev in SEVERITY_ORDER:
        if counts.get(sev):
            lines.append(f"  - {sev.capitalize()}: {counts[sev]}")
    lines += [
        f"- Secrets in working tree: {by_category.get('secret', 0)}",
        f"- Secrets in git history: {by_category.get('secret-in-history', 0)}",
        f"- High-entropy strings (unconfirmed): {by_category.get('high-entropy-string', 0)}",
        f"- Dangerous code patterns: {by_category.get('dangerous-pattern', 0)}",
        "",
    ]

    if diff_result:
        lines += [
            f"## Changes since {diff_result['compared_against']}",
            f"- New findings: {len(diff_result['new_findings'])}",
            f"- Resolved findings: {len(diff_result['resolved_findings'])}",
            "",
        ]
        if diff_result["new_findings"]:
            lines.append("### New findings")
            lines += [_format_finding_line(f) for f in diff_result["new_findings"]]
            lines.append("")
    else:
        lines.append("_Baseline run — no previous scan to compare against._\n")

    if by_category.get("secret") or by_category.get("secret-in-history"):
        lines.append("## Secrets")
        for f in findings:
            if f["category"] in ("secret", "secret-in-history"):
                lines.append(_format_finding_line(f))
        lines.append("")

    if by_category.get("dangerous-pattern"):
        lines.append("## Dangerous code patterns")
        for f in findings:
            if f["category"] == "dangerous-pattern":
                lines.append(_format_finding_line(f))
        lines.append("")

    if by_category.get("high-entropy-string"):
        lines.append("## High-entropy strings (review manually — may be false positives)")
        for f in findings:
            if f["category"] == "high-entropy-string":
                lines.append(_format_finding_line(f))
        lines.append("")

    report_path.write_text("\n".join(lines))
    return report_path
