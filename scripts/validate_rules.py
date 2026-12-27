#!/usr/bin/env python3
"""Validate Detection-as-Code YAML rules in soc-detections-lab."""

from __future__ import annotations

import datetime as dt
import sys
import uuid
from collections import Counter
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
DETECTIONS_DIR = REPO_ROOT / "detections"

REQUIRED_FIELDS = (
    "title",
    "id",
    "status",
    "description",
    "author",
    "date",
    "modified",
    "level",
    "domain",
    "noise_profile",
    "response_sla",
    "tags",
    "data_sources",
    "logsource",
    "detection",
    "platform_queries",
    "falsepositives",
    "tuning_notes",
    "triage_steps",
    "containment",
)

ALLOWED_STATUS = {"experimental", "test", "stable", "deprecated"}
ALLOWED_LEVELS = {"informational", "low", "medium", "high", "critical"}
ALLOWED_DOMAINS = {"endpoint", "identity", "cloud", "network"}
ALLOWED_NOISE = {"low", "medium", "high"}
REQUIRED_PLATFORMS = ("mde", "crowdstrike", "fortisiem")
LIST_FIELDS = ("data_sources", "falsepositives", "tuning_notes", "triage_steps", "containment")
ALLOWED_TACTICS = {
    "reconnaissance",
    "resource-development",
    "initial-access",
    "execution",
    "persistence",
    "privilege-escalation",
    "defense-evasion",
    "credential-access",
    "discovery",
    "lateral-movement",
    "collection",
    "command-and-control",
    "exfiltration",
    "impact",
}
PLACEHOLDER_UUID = "00000000-0000-4000-8000-000000000000"
PLACEHOLDER_PHRASES = (
    "Rule Logic (adapt attribute names",
    "Descriptive Detection Rule Title",
    "\\example.exe",
)


def _is_valid_iso_date(value: Any) -> bool:
    if isinstance(value, dt.date):
        return True
    if not isinstance(value, str):
        return False
    try:
        dt.date.fromisoformat(value)
        return True
    except ValueError:
        return False


def validate_rule_data(data: Any, path: Path) -> list[str]:
    """Return a list of validation error messages for a single parsed rule."""
    errors: list[str] = []
    if not isinstance(data, dict):
        return [f"{path}: root YAML object must be a mapping"]

    for field in REQUIRED_FIELDS:
        if field not in data or data[field] is None:
            errors.append(f"{path}: missing required field '{field}'")

    if errors:
        return errors

    for text_field in ("title", "description", "author", "response_sla"):
        if not isinstance(data[text_field], str) or not data[text_field].strip():
            errors.append(f"{path}: '{text_field}' must be a non-empty string")

    for phrase in PLACEHOLDER_PHRASES:
        if phrase in str(data.get("title", "")) or phrase in str(data.get("platform_queries", {})):
            errors.append(f"{path}: contains unfinished placeholder text '{phrase}'")

    raw_id = str(data["id"])
    try:
        parsed = uuid.UUID(raw_id)
        if parsed.version != 4:
            errors.append(f"{path}: 'id' must be a UUIDv4 (got version {parsed.version})")
        if str(parsed) == PLACEHOLDER_UUID:
            errors.append(f"{path}: 'id' must not be the template placeholder UUID")
    except ValueError:
        errors.append(f"{path}: 'id' is not a valid UUID: {raw_id}")

    if data["status"] not in ALLOWED_STATUS:
        errors.append(f"{path}: invalid status '{data['status']}'")

    if data["level"] not in ALLOWED_LEVELS:
        errors.append(f"{path}: invalid level '{data['level']}'")

    if data["domain"] not in ALLOWED_DOMAINS:
        errors.append(f"{path}: invalid domain '{data['domain']}' (allowed: {sorted(ALLOWED_DOMAINS)})")

    if data["noise_profile"] not in ALLOWED_NOISE:
        errors.append(f"{path}: invalid noise_profile '{data['noise_profile']}' (allowed: {sorted(ALLOWED_NOISE)})")

    for date_field in ("date", "modified"):
        if not _is_valid_iso_date(data[date_field]):
            errors.append(f"{path}: '{date_field}' must be ISO format YYYY-MM-DD")

    tags = data["tags"]
    if not isinstance(tags, list) or not (1 <= len(tags) <= 3):
        errors.append(f"{path}: 'tags' must be a list of 1 to 3 high-level tactic tags")
    else:
        for tag in tags:
            if not isinstance(tag, str) or not tag.startswith("attack."):
                errors.append(f"{path}: tag '{tag}' must start with 'attack.'")
                continue
            tactic = tag.removeprefix("attack.")
            if tactic not in ALLOWED_TACTICS:
                errors.append(
                    f"{path}: tag '{tag}' must be a high-level parent tactic ({sorted(ALLOWED_TACTICS)})"
                )

    logsource = data["logsource"]
    if not isinstance(logsource, dict) or not logsource.get("category") or not logsource.get("product"):
        errors.append(f"{path}: 'logsource' must include non-empty 'category' and 'product'")

    detection = data["detection"]
    if not isinstance(detection, dict) or not detection.get("condition"):
        errors.append(f"{path}: 'detection' must be a mapping containing 'condition'")

    pq = data["platform_queries"]
    if not isinstance(pq, dict):
        errors.append(f"{path}: 'platform_queries' must be a mapping")
    else:
        for platform in REQUIRED_PLATFORMS:
            query = pq.get(platform)
            if not isinstance(query, str) or not query.strip():
                errors.append(f"{path}: 'platform_queries.{platform}' must be a non-empty string")

    for list_field in LIST_FIELDS:
        items = data[list_field]
        if not isinstance(items, list) or not items or not all(isinstance(x, str) and x.strip() for x in items):
            errors.append(f"{path}: '{list_field}' must be a non-empty list of strings")

    return errors


def load_and_validate(detections_dir: Path = DETECTIONS_DIR) -> tuple[list[tuple[Path, dict[str, Any]]], list[str]]:
    """Load all YAML files under detections_dir and validate schema + uniqueness."""
    rules: list[tuple[Path, dict[str, Any]]] = []
    errors: list[str] = []
    seen_ids: dict[str, Path] = {}
    seen_titles: dict[str, Path] = {}

    rule_files = sorted(detections_dir.rglob("*.yml")) + sorted(detections_dir.rglob("*.yaml"))
    if not rule_files:
        return [], [f"{detections_dir}: no detection YAML files found"]

    for rule_path in rule_files:
        rel_path = (
            rule_path.relative_to(detections_dir.parent)
            if rule_path.is_relative_to(detections_dir.parent)
            else rule_path
        )
        folder_tactic = rule_path.parent.name
        if folder_tactic not in ALLOWED_TACTICS:
            errors.append(f"{rel_path}: parent directory '{folder_tactic}' is not an allowed tactic name")

        try:
            data = yaml.safe_load(rule_path.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            errors.append(f"{rel_path}: YAML parse error: {exc}")
            continue

        file_errors = validate_rule_data(data, rel_path)
        errors.extend(file_errors)
        if file_errors:
            continue

        rule_id = str(data["id"])
        if rule_id in seen_ids:
            errors.append(f"{rel_path}: duplicate rule id '{rule_id}' (already used in {seen_ids[rule_id]})")
            continue

        norm_title = data["title"].strip().lower()
        if norm_title in seen_titles:
            errors.append(f"{rel_path}: duplicate rule title '{data['title']}' (already used in {seen_titles[norm_title]})")
            continue

        seen_ids[rule_id] = rel_path
        seen_titles[norm_title] = rel_path
        rules.append((rule_path, data))

    return rules, errors


def main() -> int:
    rules, errors = load_and_validate()
    if errors:
        print(f"Validation failed with {len(errors)} error(s):")
        for err in errors:
            print(f"  - {err}")
        return 1

    domains = Counter(data["domain"] for _, data in rules)
    levels = Counter(data["level"] for _, data in rules)
    print(f"Validation passed: {len(rules)} detection rule(s) checked.")
    print(f"  Domains : {dict(sorted(domains.items()))}")
    print(f"  Severity: {dict(sorted(levels.items()))}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
