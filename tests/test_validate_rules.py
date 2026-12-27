"""Unit tests for soc-detections-lab validator and exporters."""

from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import generate_index  # noqa: E402
import validate_rules  # noqa: E402


def sample_rule() -> dict:
    return {
        "title": "Sample Defensive Detection",
        "id": "11111111-2222-4333-8444-555555555555",
        "status": "experimental",
        "description": "Checks validator acceptance for a compliant v2 rule.",
        "author": "Medhat Fathy (medhattfathy)",
        "date": "2026-12-27",
        "modified": "2026-12-27",
        "level": "medium",
        "domain": "endpoint",
        "noise_profile": "low",
        "response_sla": "30m",
        "tags": ["attack.execution"],
        "data_sources": ["process_creation"],
        "logsource": {"category": "process_creation", "product": "windows"},
        "detection": {"selection": {"Image|endswith": ["\\sample_bin.exe"]}, "condition": "selection"},
        "platform_queries": {
            "mde": "DeviceProcessEvents | take 10",
            "crowdstrike": "event_simpleName=ProcessRollup2 | head 10",
            "fortisiem": "phEventCategory = 4",
        },
        "falsepositives": ["Approved test utilities"],
        "tuning_notes": ["Scope exceptions by signed path."],
        "triage_steps": ["Verify parent process and user context."],
        "containment": ["Isolate endpoint if unauthorized."],
    }


class ValidateRulesTests(unittest.TestCase):
    def test_valid_rule_passes(self) -> None:
        errors = validate_rules.validate_rule_data(sample_rule(), Path("detections/execution/sample.yml"))
        self.assertEqual(errors, [])

    def test_placeholder_uuid_rejected(self) -> None:
        rule = copy.deepcopy(sample_rule())
        rule["id"] = validate_rules.PLACEHOLDER_UUID
        errors = validate_rules.validate_rule_data(rule, Path("sample.yml"))
        self.assertTrue(any("placeholder" in e for e in errors))

    def test_invalid_domain_and_noise_rejected(self) -> None:
        rule = copy.deepcopy(sample_rule())
        rule["domain"] = "unknown"
        rule["noise_profile"] = "extreme"
        errors = validate_rules.validate_rule_data(rule, Path("sample.yml"))
        self.assertTrue(any("invalid domain" in e for e in errors))
        self.assertTrue(any("invalid noise_profile" in e for e in errors))

    def test_missing_platform_query_rejected(self) -> None:
        rule = copy.deepcopy(sample_rule())
        rule["platform_queries"]["fortisiem"] = "   "
        errors = validate_rules.validate_rule_data(rule, Path("sample.yml"))
        self.assertTrue(any("fortisiem" in e for e in errors))

    def test_subtechnique_or_excess_tags_rejected(self) -> None:
        rule = copy.deepcopy(sample_rule())
        rule["tags"] = ["attack.t1059.001"]
        errors = validate_rules.validate_rule_data(rule, Path("sample.yml"))
        self.assertTrue(any("high-level parent tactic" in e for e in errors))

        rule["tags"] = [
            "attack.execution",
            "attack.persistence",
            "attack.defense-evasion",
            "attack.discovery",
        ]
        errors = validate_rules.validate_rule_data(rule, Path("sample.yml"))
        self.assertTrue(any("1 to 3" in e for e in errors))

    def test_repository_rules_are_valid_and_exports_build(self) -> None:
        rules, errors = validate_rules.load_and_validate()
        self.assertEqual(errors, [])
        self.assertGreaterEqual(len(rules), 14)

        outputs = generate_index.build_outputs(rules)
        self.assertIn(generate_index.CATALOG_PATH, outputs)
        self.assertIn(generate_index.DIST_JSON_PATH, outputs)
        self.assertGreaterEqual(len(outputs), 1 + 1 + 3 + (len(rules) * 4))


if __name__ == "__main__":
    unittest.main()
