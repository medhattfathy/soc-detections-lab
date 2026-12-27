// Title    : Endpoint Security Control or Audit Logging Tampering
// ID       : b79c50bb-7a3d-4375-b7e6-74c7887a9cbf
// Severity : high | Status: test | Domain: endpoint
// Tags     : attack.defense-evasion
// Source   : detections/defense-evasion/security-tool-tampering.yml
#event_simpleName=ProcessRollup2
| CommandLine=/(DisableRealtimeMonitoring|DisableBehaviorMonitoring|DisableIOAVProtection|Clear-EventLog)/i
  OR (ImageFileName=/\\wevtutil\.exe$/i AND CommandLine=/\scl\s/i)
  OR (CommandLine=/Add-MpPreference/i AND CommandLine=/(ExclusionPath|ExclusionProcess)/i)
| select([@timestamp, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
| sort(@timestamp, order=desc)
