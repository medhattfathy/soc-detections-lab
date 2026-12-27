#!/usr/bin/env python3
"""Quick CLI lookup to search detection rules and print platform queries during shift work."""

from __future__ import annotations

import argparse
import sys

from validate_rules import ALLOWED_DOMAINS, ALLOWED_LEVELS, REQUIRED_PLATFORMS, load_and_validate


def main() -> int:
    parser = argparse.ArgumentParser(description="Search detections and print MDE/CrowdStrike/FortiSIEM queries.")
    parser.add_argument("keyword", nargs="?", default="", help="Keyword to match title, description, tags, or queries")
    parser.add_argument("--platform", choices=REQUIRED_PLATFORMS, help="Print full query for a specific platform")
    parser.add_argument("--domain", choices=sorted(ALLOWED_DOMAINS), help="Filter by domain")
    parser.add_argument("--level", choices=sorted(ALLOWED_LEVELS), help="Filter by severity level")
    parser.add_argument("--tactic", help="Filter by tactic name (e.g., execution, persistence)")
    args = parser.parse_args()

    rules, errors = load_and_validate()
    if errors:
        print("Validation errors found; run `python scripts/validate_rules.py` first.", file=sys.stderr)
        return 1

    kw = args.keyword.strip().lower()
    matches = []
    for path, data in rules:
        if args.domain and data["domain"] != args.domain:
            continue
        if args.level and data["level"] != args.level:
            continue
        if args.tactic and path.parent.name != args.tactic.lower():
            continue
        if kw:
            haystack = " ".join([
                data["title"],
                data["description"],
                " ".join(data["tags"]),
                " ".join(data["data_sources"]),
                " ".join(data["platform_queries"].values()),
            ]).lower()
            if kw not in haystack:
                continue
        matches.append((path, data))

    if not matches:
        print("No matching rules found.")
        return 0

    for path, data in matches:
        rel = path.relative_to(path.parents[2]).as_posix()
        print(f"[{data['level'].upper()}] {data['title']} ({data['domain']} | {path.parent.name})")
        print(f"  File: {rel} | Status: {data['status']} | Noise: {data['noise_profile']} | SLA: {data['response_sla']}")
        if args.platform:
            print(f"\n--- {args.platform.upper()} QUERY ---")
            print(data["platform_queries"][args.platform].rstrip())
            print("--- END ---\n")
        else:
            print(f"  Tags: {', '.join(data['tags'])}")
            print()

    print(f"Matched {len(matches)} rule(s).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
