"""Command-line interface."""
import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

from . import __version__
from .scanner import scan

def main(argv=None):
    parser = argparse.ArgumentParser(prog="openconfigguard", description="Scan local configuration files for common deployment risks.")
    parser.add_argument("path", nargs="?", default=".", help="Project directory (default: current directory)")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--fail-on", choices=("high", "medium", "none"), default="high")
    parser.add_argument("--check-required", action="store_true", help="Compare a dotenv template with a local environment file.")
    parser.add_argument("--env-file", default=".env")
    parser.add_argument("--template", default=".env.example")
    parser.add_argument("--version", action="version", version=__version__)
    args = parser.parse_args(argv)
    try:
        findings = scan(Path(args.path), args.check_required, args.env_file, args.template)
    except (OSError, ValueError, UnicodeError):
        print("OpenConfigGuard: invalid project, unreadable template, or unsafe environment path.", file=sys.stderr)
        return 2
    if args.format == "json":
        print(json.dumps({"version": __version__, "findings": [asdict(f) for f in findings]}, indent=2))
    else:
        for f in findings:
            location = f"{f.path}:{f.line}" if f.line else f.path
            print(f"{f.severity.upper():6} {f.rule} {location} — {f.message}")
        print(f"{len(findings)} finding(s). Setting values are not displayed.")
    levels = {"high": 2, "medium": 1, "none": 3}
    return int(any(levels[f.severity] >= levels[args.fail_on] for f in findings))
