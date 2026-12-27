// Title    : Remote Service Creation for Potential Lateral Movement
// ID       : c3cbbc47-c0aa-46a5-aa6c-a30ee0b97e43
// Severity : high | Status: experimental | Domain: endpoint
// Tags     : attack.lateral-movement, attack.persistence
// Source   : detections/lateral-movement/remote-service-execution.yml
#event_simpleName=ProcessRollup2
| (ImageFileName=/\\sc\.exe$/i AND CommandLine=/\\\\/i AND CommandLine=/create/i)
  OR ImageFileName=/\\(psexec|psexec64|psexesvc)\.exe$/i
  OR CommandLine=/(ADMIN\$|\\C\$\\)/i
| regex(field="CommandLine", regex="\\\\\\\\(?<TargetHost>[A-Za-z0-9\\.\\-]+)", strict=false)
| groupBy([ComputerName, UserName, ImageFileName], function=[count(as=Events), collect([TargetHost, CommandLine], limit=15)])
| sort(Events, order=desc)
