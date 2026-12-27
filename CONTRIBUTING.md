# Contributing — Detection-as-Code Workflow

## Rule Lifecycle

| Status | Meaning |
| --- | --- |
| `experimental` | Newly authored rule; validate for noise in hunt mode before alerting. |
| `test` | Running in alert-only/audit mode while tuning false positives and SLAs. |
| `stable` | Tuned, reviewed, and ready for production alerting with documented triage steps. |
| `deprecated` | Superseded or retired (keep reference to replacement if applicable). |

## Adding a Rule

1. Scaffold with `python scripts/new_rule.py --title "..." --tactic <tactic> --level <level> --domain <endpoint|identity|cloud|network>`.
2. Complete `detection`, `platform_queries` (`mde`, `crowdstrike`, `fortisiem`), `falsepositives`, `tuning_notes`, `triage_steps`, and `containment`.
3. Use 1–3 high-level parent tactic tags (`attack.execution`, `attack.persistence`, etc.).
4. Never commit real internal hostnames, IPs, credentials, or exported customer telemetry.
5. Run the local CI suite before pushing:
   ```bash
   python scripts/validate_rules.py
   python scripts/generate_index.py
   python scripts/generate_index.py --check
   python -m unittest discover -s tests -v
   ```
