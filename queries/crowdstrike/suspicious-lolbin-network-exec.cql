// Title    : Built-in System Utility Performing Remote URL Execution
// ID       : 13b44b47-0504-4dd7-9d27-e948287ea223
// Severity : high | Status: test | Domain: endpoint
// Tags     : attack.execution, attack.defense-evasion
// Source   : detections/execution/suspicious-lolbin-network-exec.yml
#event_simpleName=ProcessRollup2
| ImageFileName=/\\(certutil|bitsadmin|mshta|regsvr32|rundll32)\.exe$/i
| CommandLine=/(https?:\/\/|urlcache|\/transfer)/i
| regex(field="CommandLine", regex="(?<ReferencedUrl>https?://[^\\s\"']+)", strict=false)
| select([@timestamp, ComputerName, UserName, ParentBaseFileName, ImageFileName, ReferencedUrl, CommandLine])
| sort(@timestamp, order=desc)
