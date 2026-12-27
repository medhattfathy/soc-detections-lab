# soc-detections-lab

Production-minded **Detection-as-Code** repository by **Medhat Fathy (`medhattfathy`)** built for real-world **Tier-less SOC** operations across:

- **Microsoft Defender for Endpoint / Sentinel** (`KQL`)
- **CrowdStrike Falcon** (classic Event Search / FQL)
- **FortiSIEM / FortiGate** (filter & correlation expressions)
- **Sigma** (clean standard `.yml` exports)

```mermaid
flowchart LR
  YAML["detections/**/*.yml<br/>(Single Source of Truth)"] --> VAL["scripts/validate_rules.py<br/>Schema, UUIDv4, Tactics, Dups"]
  VAL --> GEN["scripts/generate_index.py"]
  GEN --> KQL["queries/mde/*.kql + README"]
  GEN --> FQL["queries/crowdstrike/*.fql + README"]
  GEN --> FSIEM["queries/fortisiem/*.fsiem + README"]
  GEN --> SIGMA["queries/sigma/*.yml"]
  GEN --> JSON["dist/detections.json"]
  GEN --> CAT["DETECTIONS.md<br/>(Tactic × Severity Matrix)"]
```

## What Makes This Repo Practical on Shift

- **60 multi-platform detections** spanning:
  - **Microsoft Cloud** (Entra ID, M365, Exchange Online, SharePoint/OneDrive, Teams, Azure RBAC & Key Vault)
  - **Identity** (VPN/Entra password spray → success, MFA fatigue, impossible travel, legacy auth)
  - **Endpoint** (Windows & Linux: ClickFix, LOLBins, LSASS, NTDS, UAC bypass, WMI/Run/Startup/Cron persistence, ransomware pre-encryption)
  - **Network / FortiGate** (C2 beaconing, DNS tunneling, suspicious User-Agents, firewall/syslog tampering, lateral SMB/RDP/WinRM fan-out, exfiltration spikes)
- **One YAML → 5 Exports**: Every rule compiles cleanly to standalone `.kql`, `.fql`, `.fsiem`, pure Sigma `.yml`, and `dist/detections.json` — zero drift between SIEMs and docs.
- **Tuned for Real SOC Work**: Every rule tracks `domain`, `noise_profile`, `response_sla`, `data_sources`, `falsepositives`, `tuning_notes`, `triage_steps`, and `containment`.
- **Fast CLI Shift Tools**:
  - `scripts/search_rules.py` — pull any KQL/Falcon/FortiSIEM query straight from the terminal in 1 second.
  - `scripts/new_rule.py` — scaffold a compliant rule with a fresh UUIDv4 automatically.
- **CI Guardrails**: GitHub Actions validates every PR/push and fails on schema errors or stale exports.

## Quick Start

```bash
pip install pyyaml
python scripts/validate_rules.py
python scripts/generate_index.py
python -m unittest discover -s tests -v
```

### Pull a Query During Triage

```bash
# List all critical/high rules
python scripts/search_rules.py --level high

# Print the MDE KQL query for ClickFix
python scripts/search_rules.py clickfix --platform mde

# Print the FortiSIEM query for VPN password spraying
python scripts/search_rules.py spray --platform fortisiem
```

### Add a New Detection

```bash
python scripts/new_rule.py \
  --title "Suspicious OAuth App Consent Grant" \
  --tactic persistence \
  --level high \
  --domain cloud
```

Then fill in the logic/queries, and run:

```bash
python scripts/validate_rules.py && python scripts/generate_index.py
```

## Repository Layout

```text
soc-detections-lab/
├── .github/workflows/validate.yml   # CI: validate rules, export drift check, unit tests
├── detections/                      # Source-of-truth YAML rules grouped by tactic
├── queries/
│   ├── mde/                         # Standalone .kql files + pack README
│   ├── crowdstrike/                 # Standalone .fql Falcon Event Search files + README
│   ├── fortisiem/                   # Standalone .fsiem files + attribute mapping README
│   └── sigma/                       # Clean pure-Sigma .yml exports
├── dist/detections.json             # Structured JSON bundle for dashboards/automation
├── scripts/
│   ├── validate_rules.py            # Schema, UUIDv4, tactic, noise/domain, placeholder checks
│   ├── generate_index.py            # Generates DETECTIONS.md & all export packs
│   ├── new_rule.py                  # Scaffolds a new compliant detection YAML
│   └── search_rules.py              # Instant CLI query lookup during shift triage
├── templates/detection-template.yml # Starter template
├── tests/test_validate_rules.py     # Unit tests
└── DETECTIONS.md                    # Auto-generated Tactic × Severity matrix & catalog
```

## Sanitization Rules

Never commit real internal hostnames, IPs, tenant IDs, tokens, or raw exported logs (`.evtx`, `.csv`, `.jsonl`). Use generic placeholders in `tuning_notes` and allow-lists (`let ApprovedHosts = dynamic([]);`).

---

## ملخص سريع (بالعربي)

ريبو **Detection-as-Code** عملي لشغل **SOC Tier-less** على **MDE / Sentinel (KQL)** و **CrowdStrike Falcon (Event Search)** و **FortiSIEM / FortiGate**.

- كل رول في ملف `YAML` واحد بيطلعلك تلقائياً ملفات جاهزة للاستيراد: `.kql` و `.fql` و `.fsiem` و **Sigma** نضيف و `dist/detections.json`.
- يغطي **60 رول** موزعة على: **Microsoft Cloud** (Entra ID / M365 / Exchange / SharePoint / Teams / Azure)، **Identity** (Spray, MFA Fatigue, Impossible Travel, Legacy Auth)، **Endpoint** (Windows & Linux)، و **Network / FortiGate**.
- معاه **اسكريبتين عمليين للشفت**: `search_rules.py` (تطلع الكويري فوراً من التيرمينال) و `new_rule.py` (تعمل رول جديدة بـ UUID جاهز).
