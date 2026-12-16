"""Report generators: plain text, JSON and a standalone HTML page."""
import html
import json
from collections import Counter

COLORS = {"HIGH": "\033[91m", "MEDIUM": "\033[93m", "LOW": "\033[94m"}
RESET = "\033[0m"
HTML_COLORS = {"HIGH": "#c62828", "MEDIUM": "#ef6c00", "LOW": "#1565c0"}


def summary(results):
    """results: {filename: [Finding]} -> Counter of severities."""
    c = Counter()
    for findings in results.values():
        for f in findings:
            c[f.severity] += 1
    return c


def to_text(results, color=False):
    out = []
    for filename, findings in results.items():
        out.append(f"=== {filename} ===")
        if not findings:
            out.append("  No issues found.")
        for f in findings:
            tag = f"[{f.severity}]"
            if color:
                tag = f"{COLORS.get(f.severity, '')}{tag}{RESET}"
            out.append(f"  {tag} {f.rule_id} line {f.line}: {f.message}")
            out.append(f"      code: {f.snippet}")
            out.append(f"      fix : {f.fix}")
        out.append("")
    c = summary(results)
    total = sum(c.values())
    out.append(f"Total: {total} issue(s) -- HIGH {c['HIGH']}, MEDIUM {c['MEDIUM']}, LOW {c['LOW']}")
    return "\n".join(out)


def to_json(results):
    data = {fn: [f.to_dict() for f in fs] for fn, fs in results.items()}
    return json.dumps(data, indent=2, ensure_ascii=False)


def to_html(results):
    c = summary(results)
    rows = []
    for filename, findings in results.items():
        for f in findings:
            color = HTML_COLORS.get(f.severity, "#333")
            rows.append(
                "<tr>"
                f"<td>{html.escape(filename)}</td><td>{f.line}</td>"
                f"<td style='color:{color};font-weight:bold'>{f.severity}</td>"
                f"<td>{f.rule_id}</td><td>{html.escape(f.message)}</td>"
                f"<td><code>{html.escape(f.snippet)}</code></td>"
                f"<td>{html.escape(f.fix)}</td></tr>")
    return f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Security Analysis Report</title>
<style>
body{{font-family:system-ui,sans-serif;margin:2rem;color:#222}}
table{{border-collapse:collapse;width:100%}}
th,td{{border:1px solid #ddd;padding:6px 8px;text-align:left;vertical-align:top;font-size:14px}}
th{{background:#f4f4f4}}
.badge{{display:inline-block;padding:4px 12px;border-radius:12px;color:#fff;margin-right:8px}}
</style></head><body>
<h1>Security Analysis Report</h1>
<p><span class="badge" style="background:{HTML_COLORS['HIGH']}">HIGH {c['HIGH']}</span>
<span class="badge" style="background:{HTML_COLORS['MEDIUM']}">MEDIUM {c['MEDIUM']}</span>
<span class="badge" style="background:{HTML_COLORS['LOW']}">LOW {c['LOW']}</span></p>
<table><tr><th>File</th><th>Line</th><th>Severity</th><th>Rule</th><th>Issue</th><th>Code</th><th>Recommended fix</th></tr>
{''.join(rows)}
</table></body></html>"""
