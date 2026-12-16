"""Command line interface.

Usage:
    python -m secanalyzer path/to/file_or_dir [--format text|json|html] [-o out] [--min-severity LOW|MEDIUM|HIGH]
"""
import argparse
import sys
from pathlib import Path

from .analyzer import analyze_file, SEVERITY_ORDER
from . import report


def collect_files(path):
    p = Path(path)
    if p.is_file():
        return [p]
    return sorted(f for f in p.rglob("*.py") if "__pycache__" not in f.parts)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="secanalyzer",
                                 description="Static security analyzer for Python code")
    ap.add_argument("path", help="Python file or directory to analyze")
    ap.add_argument("--format", choices=["text", "json", "html"], default="text")
    ap.add_argument("-o", "--output", help="write report to this file")
    ap.add_argument("--min-severity", choices=["LOW", "MEDIUM", "HIGH"], default="LOW",
                    help="hide findings below this severity")
    args = ap.parse_args(argv)

    files = collect_files(args.path)
    if not files:
        print("No Python files found.", file=sys.stderr)
        return 2

    limit = SEVERITY_ORDER[args.min_severity]
    results = {}
    for f in files:
        findings = analyze_file(f)
        results[str(f)] = [x for x in findings if SEVERITY_ORDER.get(x.severity, 9) <= limit]

    if args.format == "json":
        text = report.to_json(results)
    elif args.format == "html":
        text = report.to_html(results)
    else:
        text = report.to_text(results, color=(sys.stdout.isatty() and not args.output))

    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
        print(f"Report written to {args.output}")
    else:
        print(text)

    has_high = any(x.severity == "HIGH" for fs in results.values() for x in fs)
    return 1 if has_high else 0


if __name__ == "__main__":
    sys.exit(main())
