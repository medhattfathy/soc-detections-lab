// Title    : Anomalous Access or Dumping Activity Targeting LSASS
// ID       : 1bc749ad-d7e6-442e-93c0-8c7b7134d705
// Severity : critical | Status: experimental | Domain: endpoint
// Tags     : attack.credential-access
// Source   : detections/credential-access/suspicious-lsass-access.yml
(#event_simpleName=ProcessRollup2 AND CommandLine=/lsass/i AND CommandLine=/(minidump|procdump|comsvcs|sekurlsa)/i)
  OR (#event_simpleName=LsassHandleOpen AND !in(field="SourceProcessName", values=["CSFalconService.exe","MsMpEng.exe","svchost.exe"], ignoreCase=true))
| select([@timestamp, ComputerName, UserName, #event_simpleName, SourceProcessName, ImageFileName, CommandLine, SHA256HashData])
| sort(@timestamp, order=desc)
