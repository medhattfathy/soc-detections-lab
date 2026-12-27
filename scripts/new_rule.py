#!/usr/bin/env python3
"""Scaffold a new Detection-as-Code YAML rule with a fresh UUIDv4."""

from __future__ import annotations

import argparse
import datetime as dt
import re
import sys
import uuid
from pathlib import Path

from validate_rules import ALLOWED_DOMAINS, ALLOWED_LEVELS, ALLOWED_TACTICS, DETECTIONS_DIR


def slugify(text: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return slug or "new-detection"


def build_yaml(title: str, tactic: str, level: str, domain: str, author: str) -> str:
    today = dt.date.today().isoformat()
    rule_id = str(uuid.uuid4())
    return f"""title: {title}
id: {rule_id}
status: experimental
description: Describe the suspicious behavior, impact, and why this detection matters.
author: {author}
date: {today}
modified: {today}
level: {level}
domain: {domain}
noise_profile: low
response_sla: 30m
tags:
  - attack.{tactic}
data_sources:
  - process_creation
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine|contains:
      - 'replace-with-pattern'
  condition: selection
platform_queries:
  mde: |
    let Lookback = 24h;
    DeviceProcessEvents
    | where Timestamp > ago(Lookback)
    | where ProcessCommandLine has "replace-with-pattern"
    | project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, FileName, ProcessCommandLine
  crowdstrike: |
    event_simpleName=ProcessRollup2 CommandLine="*replace-with-pattern*"
    | table _time, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine
    | sort - _time
  fortisiem: |
    phEventCategory = 4 AND cmdLine CONTAIN "replace-with-pattern"
    GROUP BY hostName, user, procName
    CONDITION: COUNT(*) >= 1 WITHIN 5 MINUTE
falsepositives:
  - Document expected benign admin or application scenarios here
tuning_notes:
  - Replace placeholders with tightly scoped exclusions validated against baseline telemetry.
triage_steps:
  - Verify user, asset role, and parent/source context.
  - Check related network, identity, and file events within +/-15 minutes.
containment:
  - Isolate or disable affected host/account if unauthorized activity is confirmed.
references: []
"""


def main() -> int:
    parser = argparse.ArgumentParser(description="Create a new detection rule YAML file.")
    parser.add_argument("--title", required=True, help="Rule title")
    parser.add_argument("--tactic", required=True, choices=sorted(ALLOWED_TACTICS), help="Primary tactic folder")
    parser.add_argument("--level", default="medium", choices=sorted(ALLOWED_LEVELS), help="Severity level")
    parser.add_argument("--domain", default="endpoint", choices=sorted(ALLOWED_DOMAINS), help="Telemetry domain")
    parser.add_argument("--author", default="Medhat Fathy (medhattfathy)", help="Rule author")
    parser.add_argument("--slug", help="Optional custom filename slug")
    args = parser.parse_args()

    filename = f"{args.slug or slugify(args.title)}.yml"
    target = DETECTIONS_DIR / args.tactic / filename
    if target.exists():
        print(f"Error: {target} already exists.", file=sys.stderr)
        return 1

    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(build_yaml(args.title, args.tactic, args.level, args.domain, args.author), encoding="utf-8", newline="\n")
    print(f"Created {target.relative_to(DETECTIONS_DIR.parent)}")
    print("Next steps: fill in real logic/queries, then run validate_rules.py and generate_index.py.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
