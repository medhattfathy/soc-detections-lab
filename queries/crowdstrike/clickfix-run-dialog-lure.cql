// Title    : User-Assisted Script Launch via Run Dialog (ClickFix Pattern)
// ID       : bd93b9f6-a286-4032-8931-5b61d9c2d17f
// Severity : high | Status: experimental | Domain: endpoint
// Tags     : attack.initial-access, attack.execution
// Source   : detections/execution/clickfix-run-dialog-lure.yml
#event_simpleName=ProcessRollup2
| ParentBaseFileName=/^explorer\.exe$/i
| ImageFileName=/\\(powershell|pwsh|cmd|mshta)\.exe$/i
| CommandLine=/(https?:\/\/|\biex\b|\birm\b|\bcurl\b|DownloadString|-w\s+hidden|encodedcommand)/i
| regex(field="CommandLine", regex="(?<ReferencedUrl>https?://[^\\s\"']+)", strict=false)
| select([@timestamp, ComputerName, UserName, ParentBaseFileName, ImageFileName, ReferencedUrl, CommandLine])
| sort(@timestamp, order=desc)
