# دليل المذاكرة الكامل — `soc-detections-lab` (60 رول)

> مرجع عملي بالعربي لشغل **SOC Tier-less** على **MDE / Sentinel (KQL)** و **CrowdStrike Falcon (Event Search / `.fql`)** و **FortiSIEM / FortiGate (`.fsiem`)**.

---

## 1) إزاي تشغّل المشروع على جهازك (PowerShell)

افتح PowerShell جوه فولدر المشروع:

```powershell
cd soc-detections-lab
pip install pyyaml
```

| الأمر | بيعمل إيه؟ | إمتى تستخدمه؟ |
| --- | --- | --- |
| `python scripts/validate_rules.py` | يفحص كل الـ 60 رول (Schema + UUIDv4 + Tactics + Duplicates) | بعد أي تعديل أو إضافة رول |
| `python scripts/generate_index.py` | يولّد الـ 245 ملف export تلقائياً (`.kql`, `.fql`, `.fsiem`, Sigma, JSON, `DETECTIONS.md`) | بعد أي تعديل في `detections/` |
| `python scripts/generate_index.py --check` | يتأكد إن مفيش ملف export قديم (نفس خطوة GitHub Actions) | قبل الـ commit / push |
| `python -m unittest discover -s tests -v` | يشغّل اختبارات الـ validator | للتأكد إن السكريبتات سليمة |
| `python scripts/search_rules.py <keyword> --platform <mde|crowdstrike|fortisiem>` | يسحب الكويري كاملة في التيرمينال في ثانية | وإنت في الشفت أو بتذاكر |
| `python scripts/new_rule.py --title "..." --tactic <tactic> --level <level> --domain <domain>` | يعمل ملف YAML جديد بـ UUIDv4 جاهز | لما تضيف رول من واقع شغلك |

أمثلة سريعة لـ `search_rules.py`:

```powershell
python scripts/search_rules.py --domain cloud
python scripts/search_rules.py --level critical
python scripts/search_rules.py mfa --platform mde
python scripts/search_rules.py clickfix --platform crowdstrike
python scripts/search_rules.py fortigate --platform fortisiem
```

---

## 2) شرح هيكل الريبو (Detection-as-Code)

فكرة الـ **Detection-as-Code** إنك تكتب الرول **مرة واحدة بس** كملف `YAML`، وتسيب السكريبتات تفحصها وتطلّع منها نسخ جاهزة لكل منصة بدون تكرار أو اختلاف.

| المسار | دوره |
| --- | --- |
| `detections/<tactic>/*.yml` | **الأصل الوحيد (Single Source of Truth)** — فيه 60 رول متقسمين حسب الـ Tactic. ده المكان الوحيد اللي بتعدّل فيه. |
| `queries/mde/*.kql` + `README.md` | 60 ملف KQL منفصل جاهز لـ Microsoft Defender Advanced Hunting أو Sentinel. |
| `queries/crowdstrike/*.fql` + `README.md` | 60 ملف **CrowdStrike Falcon Event Search** (Classic SPL-style — مش LogScale). |
| `queries/fortisiem/*.fsiem` + `README.md` | 60 ملف Expression لـ FortiSIEM مع جدول تطابق أسماء الحقول. |
| `queries/sigma/*.yml` | 60 نسخة Pure Sigma نضيفة بدون أي حقول custom. |
| `dist/detections.json` | JSON موحّد لو حبيت تبني dashboard أو تربطه ببورتفوليوك. |
| `DETECTIONS.md` | الكتالوج الكامل + **Coverage Matrix (Tactic × Severity)**. |
| `.github/workflows/validate.yml` | GitHub Actions بيشتغل تلقائياً مع كل push/PR عشان يتحقق من صحة الرولز وإن الـ exports متحدثة. |

> **قاعدة ذهبية:** عدّل دايماً في `detections/**/*.yml` بس — متعدلش في `queries/` أو `DETECTIONS.md` بإيدك لأن `generate_index.py` بيعيد كتابتهم تلقائياً.

### معاني حقول الـ YAML في كل رول
- `id`: رقم تعريفي فريد (UUIDv4) عشان الرول متتكررش وتعرف تتبعها في أي SIEM.
- `status`: مرحلة نضج الرول (`experimental` جديدة → `test` بتتجرب وبتتظبط → `stable` شغالة production → `deprecated` متقاعدة).
- `level`: درجة الخطورة (`low`, `medium`, `high`, `critical`).
- `domain`: نوع الـ telemetry (`endpoint`, `cloud`, `identity`, `network`).
- `noise_profile`: مستوى الضوضاء المتوقع (`low` / `medium` / `high`).
- `response_sla`: الوقت المستهدف للبدء في التحقيق (مثلاً `10m`, `15m`, `30m`).
- `falsepositives` و `tuning_notes`: إيه اللي ممكن يطلع غلط وإزاي تعمله allow-list ضيق ومحكم (Path + Signer + Parent) مش استثناء واسع يعمي الكشف.
- `triage_steps` و `containment`: خطوات الفحص السريع والعزل لو اتأكدت إنه True Positive.

---

## 3) قاموس سريع للتحويل بين المنصات التلاتة

| المفهوم | MDE / Sentinel (KQL) | CrowdStrike Falcon (`.fql`) | FortiSIEM (`.fsiem`) |
| --- | --- | --- | --- |
| جدول العمليات | `DeviceProcessEvents` | `event_simpleName=ProcessRollup2` | `eventType IN ("Win-Sysmon-1", "Win-Security-4688")` |
| اسم الجهاز | `DeviceName` | `ComputerName` | `hostName` |
| اسم اليوزر | `AccountName` | `UserName` | `user` |
| العملية الأب | `InitiatingProcessFileName` | `ParentBaseFileName` | `parentProcName` |
| العملية الابن | `FileName` / `FolderPath` | `ImageFileName` | `procName` |
| سطر الأوامر | `ProcessCommandLine` | `CommandLine` | `cmdLine` |
| اتصالات الشبكة | `DeviceNetworkEvents` | `event_simpleName=NetworkConnectIP4` | `phEventCategory = 3` (FortiGate) |
| IP المصدر / الهدف | `SourceIP` / `DestinationIP` | `srcIpAddr` / `RemoteAddressIP4` | `srcIpAddr` / `destIpAddr` |
| تجميع زمني | `bin(Timestamp, 5m)` | `bucket _time span=5m` | `WITHIN 5 MINUTE` |
| عدّ فريد (Distinct) | `dcount(Field)` | `dc(Field)` | `DISTINCT(Field)` |
| استخراج Regex | `extract(@"...", 1, Field)` | `rex field=Field "(?<Name>...)"` | `CONTAIN` / regex parser |
| إخفاء IPs داخلية | `not (ipv4_is_private(IP))` | `NOT cidrmatch("10.0.0.0/8", IP)` | `NOT IN (PRIVATE_IP_RANGES)` |

---

## 4) أهم 6 أنماط كشف (Detection Patterns) للمذاكرة

### أ) Parent-Child Anomaly + Regex Extraction (`ClickFix`)
- **الملف:** `detections/execution/clickfix-run-dialog-lure.yml`
- **ليه مهم:** لقطة `explorer.exe` → `powershell`/`cmd`/`mshta` ومعاه URL أو `iex`/`irm` بتكشف هجمات Fake CAPTCHA و `Win+R` المنتشرة حالياً.
- **المهارة اللي تتعلمها:** استخراج الرابط أوتوماتيك من سطر الأوامر (`extract()` في KQL / `rex` في Falcon) عشان توفر وقت في الـ Triage.

### ب) Failed Burst → Success Join (مهم جداً للـ Identity والـ VPN)
- **الملفات:** `vpn-password-spray-success.yml` و `entra-mfa-fatigue-burst.yml`
- **ليه مهم:** المحاولة الفاشلة لوحدها ضوضاء عالية، لكن **فشل متكرر وبعده نجاح في نفس النافذة الزمنية** = Alert Critical عالي الدقة.
- **المهارة اللي تتعلمها:**
  - في KQL: `let Fails` + `let Successes` + `join kind=inner` مع شرط وقت `between`.
  - في Falcon: `bucket _time span=15m` + `stats count(eval(...))` + `where`.
  - في FortiSIEM: `GROUP BY` مع شرطين `COUNT(WHERE ...) AND COUNT(WHERE ...) WITHIN ...`.

### ج) Statistical Hunting (`Jitter Ratio` + `Rarity`)
- **الملف:** `detections/command-and-control/outbound-beaconing-rare-dest.yml`
- **الفكرة:** الـ C2 Beacon بيتكرر بفاصل زمني شبه ثابت. في KQL بنحسب `DeltaSec` باستخدام `prev(Timestamp)` وبعدين `JitterRatio = stdev(DeltaSec) / avg(DeltaSec)` (كل ما يقرب من 0 يبقى آلي مش بشري)، وبنزود فلتر ندرة `HostCount <= 3` عشان نشيل مواقع Microsoft/Google.
- **ملحوظة ذهبية في Falcon:** لازم تحسب الندرة `eventstats dc(ComputerName) as HostCount by RemoteAddressIP4` **قبل** ما تعمل `stats ... by ComputerName`، وإلا `dc(ComputerName)` هتطلع `1` دايماً!

### د) Fan-Out Detection (التحرك الجانبي والاستطلاع)
- **الملفات:** `anomalous-ad-recon-burst.yml`، `winrm-powershell-remoting-fanout.yml`، `smb-rdp-internal-fanout.yml`، `network-internal-port-scan-fanout.yml`
- **الفكرة:** جهاز واحد بيكلم عدد غير طبيعي من الأجهزة/البورتات/أدوات الاستطلاع في نافذة زمنية قصيرة (5–15 دقيقة).

### هـ) Microsoft Cloud Compromise Chain (Entra ID / M365 / Azure)
- **امشي ورا السلسلة دي بالترتيب:**
  1. `Initial Access`: `entra-legacy-auth-mfa-bypass` · `entra-aitm-impossible-travel` · `vpn-password-spray-success`
  2. `Credential Access`: `entra-mfa-fatigue-burst` · `azure-keyvault-secret-enumeration`
  3. `Persistence`: `entra-oauth-app-consent-grant` · `entra-app-secret-added` · `entra-mfa-method-registered` · `suspicious-inbox-forwarding-rule` · `m365-external-mail-forwarding-config`
  4. `Privilege Escalation`: `entra-privileged-role-assignment` · `azure-owner-role-assigned`
  5. `Defense Evasion`: `entra-conditional-access-modified` · `m365-audit-logging-disabled` · `azure-diagnostic-settings-deleted`
  6. `Collection / Exfil / Impact`: `m365-mass-mail-items-accessed` · `sharepoint-mass-file-download` · `sharepoint-anonymous-link-created` · `teams-external-file-share-spike` · `azure-storage-public-access-enabled`

### و) Multi-Stage Correlation
- **الملف:** `detections/exfiltration/bulk-archive-cloud-staging.yml`
- **الفكرة:** ربط مرحلتين متتاليتين على نفس الجهاز في نافذة 60 دقيقة: ضغط ملفات (`7z`/`rar`) في مسار staging + تشغيل أداة نقل (`rclone`/`winscp`/`filezilla`).

---

## 5) فهرس الـ 60 رول كامل للمذاكرة (حسب Domain)

### Microsoft Cloud (Entra ID / M365 / Exchange / SharePoint / Teams / Azure) — (15 رول)

| # | Severity | Tactic | Title | SLA / Noise | File |
| ---: | --- | --- | --- | --- | --- |
| 1 | `critical` | `defense-evasion` | Azure Diagnostic Setting or Activity Log Alert Deleted | `10m` / `low` | `detections/defense-evasion/azure-diagnostic-settings-deleted.yml` |
| 2 | `critical` | `defense-evasion` | Entra ID Conditional Access Policy Modified or Disabled | `10m` / `low` | `detections/defense-evasion/entra-conditional-access-modified.yml` |
| 3 | `critical` | `defense-evasion` | Microsoft 365 Unified or Mailbox Audit Logging Disabled | `10m` / `low` | `detections/defense-evasion/m365-audit-logging-disabled.yml` |
| 4 | `high` | `collection` | High-Volume MailItemsAccessed Burst from Single IP | `20m` / `medium` | `detections/collection/m365-mass-mail-items-accessed.yml` |
| 5 | `high` | `credential-access` | Burst of Azure Key Vault Secret Reads from Unexpected Principal | `15m` / `low` | `detections/credential-access/azure-keyvault-secret-enumeration.yml` |
| 6 | `high` | `exfiltration` | Bulk SharePoint or OneDrive File Download Spike | `20m` / `medium` | `detections/exfiltration/sharepoint-mass-file-download.yml` |
| 7 | `high` | `impact` | Azure Storage Account Modified for Public Blob Access | `20m` / `low` | `detections/impact/azure-storage-public-access-enabled.yml` |
| 8 | `high` | `persistence` | Exchange Transport Rule or External Auto-Forwarding Enabled | `15m` / `low` | `detections/persistence/m365-external-mail-forwarding-config.yml` |
| 9 | `high` | `persistence` | New Credential or Secret Added to Entra ID Application | `15m` / `low` | `detections/persistence/entra-app-secret-added.yml` |
| 10 | `high` | `persistence` | Risky OAuth Application Consent Grant in Entra ID | `15m` / `low` | `detections/persistence/entra-oauth-app-consent-grant.yml` |
| 11 | `high` | `persistence` | Suspicious Mailbox Forwarding or Hiding Inbox Rule Created | `15m` / `low` | `detections/persistence/suspicious-inbox-forwarding-rule.yml` |
| 12 | `high` | `privilege-escalation` | Azure RBAC Owner or Contributor Role Assigned at Broad Scope | `15m` / `low` | `detections/privilege-escalation/azure-owner-role-assigned.yml` |
| 13 | `high` | `privilege-escalation` | Privileged Directory Role Assigned in Entra ID | `15m` / `low` | `detections/privilege-escalation/entra-privileged-role-assignment.yml` |
| 14 | `medium` | `exfiltration` | Excessive Anonymous Sharing Links Created in SharePoint | `30m` / `medium` | `detections/exfiltration/sharepoint-anonymous-link-created.yml` |
| 15 | `medium` | `exfiltration` | Microsoft Teams External File Sharing Spike | `30m` / `medium` | `detections/exfiltration/teams-external-file-share-spike.yml` |

### Identity & Authentication (VPN / Entra ID / MFA) — (5 رول)

| # | Severity | Tactic | Title | SLA / Noise | File |
| ---: | --- | --- | --- | --- | --- |
| 1 | `critical` | `credential-access` | MFA Push Fatigue Burst Followed by Sign-In Success | `10m` / `low` | `detections/credential-access/entra-mfa-fatigue-burst.yml` |
| 2 | `critical` | `initial-access` | VPN or Identity Password Spraying Followed by Successful Sign-In | `10m` / `low` | `detections/initial-access/vpn-password-spray-success.yml` |
| 3 | `high` | `initial-access` | Entra ID Rapid Impossible Travel Sign-In Anomaly | `15m` / `medium` | `detections/initial-access/entra-aitm-impossible-travel.yml` |
| 4 | `high` | `initial-access` | Successful Entra ID Sign-In via Legacy Authentication Protocol | `20m` / `low` | `detections/initial-access/entra-legacy-auth-mfa-bypass.yml` |
| 5 | `medium` | `persistence` | New MFA Method Registered in Entra ID | `30m` / `medium` | `detections/persistence/entra-mfa-method-registered.yml` |

### Endpoint (Windows & Linux) — (28 رول)

| # | Severity | Tactic | Title | SLA / Noise | File |
| ---: | --- | --- | --- | --- | --- |
| 1 | `critical` | `credential-access` | Active Directory Database (NTDS.dit) Extraction Activity | `10m` / `low` | `detections/credential-access/windows-ntds-shadowcopy-access.yml` |
| 2 | `critical` | `credential-access` | Anomalous Access or Dumping Activity Targeting LSASS | `10m` / `low` | `detections/credential-access/suspicious-lsass-access.yml` |
| 3 | `critical` | `credential-access` | Windows Credential Registry Hive Export via reg.exe | `10m` / `low` | `detections/credential-access/windows-registry-hive-save.yml` |
| 4 | `critical` | `execution` | Suspicious Linux Interactive Shell Redirection Pattern | `10m` / `low` | `detections/execution/linux-reverse-shell-pattern.yml` |
| 5 | `critical` | `impact` | Volume Shadow Copy or Backup Recovery Deletion | `10m` / `low` | `detections/impact/ransomware-shadowcopy-deletion.yml` |
| 6 | `high` | `defense-evasion` | Endpoint Security Control or Audit Logging Tampering | `15m` / `low` | `detections/defense-evasion/security-tool-tampering.yml` |
| 7 | `high` | `defense-evasion` | Suspicious PowerShell Script-Scanning Evasion Indicators | `15m` / `low` | `detections/defense-evasion/windows-amsi-scriptblock-bypass.yml` |
| 8 | `high` | `discovery` | Anomalous Active Directory Graph Enumeration Tooling | `15m` / `low` | `detections/discovery/windows-bloodhound-collector-indicators.yml` |
| 9 | `high` | `execution` | Built-in System Utility Performing Remote URL Execution | `15m` / `low` | `detections/execution/suspicious-lolbin-network-exec.yml` |
| 10 | `high` | `execution` | MSHTA or Regsvr32 Executing Scriptlet or Temp Payload | `15m` / `low` | `detections/execution/hta-scriptlet-execution.yml` |
| 11 | `high` | `execution` | PowerShell Remote Download and Execution Pattern | `15m` / `low` | `detections/execution/powershell-download-cradle.yml` |
| 12 | `high` | `execution` | Suspicious Script Host Execution from Office or Browser Parent | `15m` / `low` | `detections/execution/suspicious-script-host-execution.yml` |
| 13 | `high` | `execution` | User-Assisted Script Launch via Run Dialog (ClickFix Pattern) | `15m` / `low` | `detections/execution/clickfix-run-dialog-lure.yml` |
| 14 | `high` | `execution` | WMIC Process Creation or Remote Execution Pattern | `15m` / `low` | `detections/execution/wmic-remote-process-create.yml` |
| 15 | `high` | `exfiltration` | Bulk Archive Creation Followed by Unapproved Transfer Utility | `15m` / `medium` | `detections/exfiltration/bulk-archive-cloud-staging.yml` |
| 16 | `high` | `lateral-movement` | Remote Service Creation for Potential Lateral Movement | `15m` / `low` | `detections/lateral-movement/remote-service-execution.yml` |
| 17 | `high` | `lateral-movement` | WinRM / PowerShell Remoting Fan-Out to Multiple Internal Hosts | `15m` / `medium` | `detections/lateral-movement/winrm-powershell-remoting-fanout.yml` |
| 18 | `high` | `persistence` | Unexpected Modification of Linux SSH authorized_keys | `20m` / `low` | `detections/persistence/linux-ssh-authorized-keys-modified.yml` |
| 19 | `high` | `persistence` | WMI Event Subscription Persistence Created | `15m` / `low` | `detections/persistence/wmi-event-subscription-created.yml` |
| 20 | `high` | `privilege-escalation` | Potential Windows UAC Bypass Registry Modification | `15m` / `low` | `detections/privilege-escalation/windows-uac-bypass-registry.yml` |
| 21 | `high` | `privilege-escalation` | Suspicious Elevated Child Process Spawning Unexpected System Shell | `15m` / `low` | `detections/privilege-escalation/windows-token-impersonation-tool.yml` |
| 22 | `medium` | `defense-evasion` | Suspicious File Timestamp Modification via PowerShell | `30m` / `low` | `detections/defense-evasion/windows-timestomp-indicator.yml` |
| 23 | `medium` | `discovery` | Anomalous Active Directory Reconnaissance Command Burst | `30m` / `medium` | `detections/discovery/anomalous-ad-recon-burst.yml` |
| 24 | `medium` | `initial-access` | Script or Executable Launched from User Downloads or Temp Folder | `30m` / `medium` | `detections/initial-access/browser-download-script-archive-exec.yml` |
| 25 | `medium` | `persistence` | Executable or Script Written to Windows Startup Folder | `30m` / `low` | `detections/persistence/windows-startup-folder-drop.yml` |
| 26 | `medium` | `persistence` | Registry Run Key Persistence Pointing to Writable Path or Script | `30m` / `medium` | `detections/persistence/registry-run-key-writable-path.yml` |
| 27 | `medium` | `persistence` | Suspicious Linux Cron Job Referencing Temp or Download Utility | `30m` / `low` | `detections/persistence/linux-cron-persistence-suspicious.yml` |
| 28 | `medium` | `persistence` | Suspicious Scheduled Task Pointing to Script or User-Writable Path | `30m` / `medium` | `detections/persistence/scheduled-task-suspicious-action.yml` |

### Network / Perimeter (FortiGate / Proxy / DNS / Traffic) — (12 رول)

| # | Severity | Tactic | Title | SLA / Noise | File |
| ---: | --- | --- | --- | --- | --- |
| 1 | `critical` | `defense-evasion` | FortiGate Syslog or SIEM Logging Configuration Modified | `10m` / `low` | `detections/defense-evasion/fortigate-syslog-config-changed.yml` |
| 2 | `high` | `command-and-control` | Periodic Low-Jitter Outbound Beaconing to Rare External IP | `30m` / `medium` | `detections/command-and-control/outbound-beaconing-rare-dest.yml` |
| 3 | `high` | `command-and-control` | Potential DNS Tunneling via Abnormally Long Subdomain Queries | `20m` / `medium` | `detections/command-and-control/dns-tunneling-high-entropy.yml` |
| 4 | `high` | `defense-evasion` | FortiGate Firewall Policy Disabled, Deleted, or Broadened | `15m` / `low` | `detections/defense-evasion/fortigate-firewall-policy-disabled.yml` |
| 5 | `high` | `exfiltration` | Large Outbound Upload to External IP on Non-Standard Port | `20m` / `medium` | `detections/exfiltration/large-outbound-upload-unusual-port.yml` |
| 6 | `high` | `impact` | Sudden Outbound Connection Spike Indicating Potential Botnet Flood | `15m` / `low` | `detections/impact/fortigate-outbound-ddos-syn-spike.yml` |
| 7 | `high` | `initial-access` | FortiGate SSL-VPN Login Success from Unexpected Country | `15m` / `low` | `detections/initial-access/fortigate-vpn-geo-anomaly.yml` |
| 8 | `high` | `initial-access` | High-Rate Failed Logins Against FortiGate Admin Interface | `15m` / `low` | `detections/initial-access/fortigate-bruteforce-admin-portal.yml` |
| 9 | `high` | `lateral-movement` | Internal SMB or RDP Connection Fan-Out | `15m` / `medium` | `detections/lateral-movement/smb-rdp-internal-fanout.yml` |
| 10 | `medium` | `command-and-control` | Outbound HTTP Request Using Rare or Scripted User-Agent | `30m` / `medium` | `detections/command-and-control/outbound-suspicious-user-agent.yml` |
| 11 | `medium` | `discovery` | Internal Host Performing Rapid Port or Host Scan | `30m` / `medium` | `detections/discovery/network-internal-port-scan-fanout.yml` |
| 12 | `medium` | `exfiltration` | Unusual Outbound DNS or ICMP Traffic Spike from Non-Server Host | `30m` / `medium` | `detections/exfiltration/fortigate-dns-or-icmp-volume-spike.yml` |

---

## 6) خطة مذاكرة 4 أيام عملية

- [ ] **اليوم 1 — Endpoint & Syntax Mapping:** افتح 5 رولز من `execution/` و `persistence/` واقرأ `.kql` و `.fql` و `.fsiem` جنب بعض، واختبر سحبهم بـ `scripts/search_rules.py`.
- [ ] **اليوم 2 — Microsoft Cloud & Identity:** امشي على سلسلة الـ Cloud الـ 6 فوق من Initial Access لحد Exfiltration/Impact، وسجّل أي Event IDs أو Tables جديدة عليك.
- [ ] **اليوم 3 — Network / FortiGate & Hunting Math:** ذاكر `outbound-beaconing-rare-dest`، `dns-tunneling-high-entropy`، `smb-rdp-internal-fanout`، `fortigate-firewall-policy-disabled`، و `large-outbound-upload-unusual-port`.
- [ ] **اليوم 4 — طبق بنفسك (Hands-on):** استخدم `scripts/new_rule.py` وضيف رول واحدة من واقع شغلك، املا الـ 3 منصات والـ tuning notes، وشغّل `validate_rules.py` ثم `generate_index.py` ثم ارفعها على GitHub وتأكد إن Actions أخضر.

---

## 7) نصيحة ذهبية في الـ Tuning

- **ممنوع** استثناء عملية كاملة بالاسم بس (زي استثناء `powershell.exe` أو `certutil.exe`).
- الاستثناء الصح يكون مركّب ومحدد: **مسار موثّق + ناشر/شهادة رقمية موقّعة (Signed) + Process الأب المتوقع + حساب الخدمة أو الـ Host المحدد**.
- دايماً ابدأ الرول الجديدة بـ `status: experimental` في وضع **Hunt**، قيس الضوضاء، ظبط الـ exclusions، بعدين ارفعها لـ `test` ثم `stable`.
