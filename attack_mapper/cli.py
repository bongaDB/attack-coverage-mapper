"""CLI: scan a rules directory -> Navigator layer.json (+ optional HTML)."""
from __future__ import annotations

import argparse
import json
import sys

from .html_report import build_html
from .layer import build_layer, coverage_summary
from .parser import scan_directory


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="attack-mapper",
        description="Generate a MITRE ATT&CK Navigator layer from detection rules.",
    )
    p.add_argument("rules_dir", help="directory containing Sigma/Falco rule files")
    p.add_argument("-o", "--output", default="layer.json", help="output layer JSON path")
    p.add_argument("--html", help="also write a static HTML heatmap to this path")
    p.add_argument("--name", default="Detection Coverage", help="layer name")
    p.add_argument("--attack-version", default="17", help="ATT&CK version the layer declares")
    p.add_argument("--domain", default="enterprise-attack", help="ATT&CK domain")
    p.add_argument("--quiet", action="store_true", help="suppress the summary")
    return p


def run(argv=None) -> int:
    args = build_parser().parse_args(argv)

    coverages = scan_directory(args.rules_dir)
    if not coverages and not args.quiet:
        print(f"warning: no ATT&CK-tagged rules found under {args.rules_dir}",
              file=sys.stderr)

    layer = build_layer(
        coverages,
        name=args.name,
        attack_version=args.attack_version,
        domain=args.domain,
    )
    with open(args.output, "w", encoding="utf-8") as fh:
        json.dump(layer, fh, indent=2)

    if args.html:
        with open(args.html, "w", encoding="utf-8") as fh:
            fh.write(build_html(coverages, title=args.name))

    if not args.quiet:
        s = coverage_summary(coverages)
        print(f"parsed {s['rules_with_techniques']} rule(s) with technique tags")
        print(f"techniques covered: {s['techniques_covered']}")
        print(f"total mappings: {s['total_mappings']}")
        if s["top_techniques"]:
            print("top techniques:")
            for tid, n in s["top_techniques"]:
                print(f"  {tid:12} {n} rule(s)")
        print(f"\nwrote {args.output}" + (f" and {args.html}" if args.html else ""))
    return 0


def main() -> None:
    sys.exit(run())


if __name__ == "__main__":
    main()
