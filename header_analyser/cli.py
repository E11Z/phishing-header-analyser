"""Command-line entry point: python -m header_analyser FILE.eml"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .report import analyse_file, format_report, to_dict


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="header_analyser",
        description="Analyse the headers of a suspicious .eml file for signs of phishing.",
    )
    parser.add_argument("files", nargs="+", type=Path, help=".eml file(s) to analyse")
    parser.add_argument(
        "--trusted-authserv-id",
        metavar="HOST",
        help="only trust Authentication-Results added by this server (e.g. mx.example.org)",
    )
    parser.add_argument("--json", action="store_true", help="print machine-readable JSON")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    results = []
    for path in args.files:
        if not path.is_file():
            print(f"error: {path} is not a file", file=sys.stderr)
            return 2
        results.append(analyse_file(path, args.trusted_authserv_id))

    if args.json:
        print(json.dumps([to_dict(r) for r in results], indent=2))
    else:
        print("\n\n".join(format_report(r) for r in results))
    return 0
