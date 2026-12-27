// Title    : Suspicious Scheduled Task Pointing to Script or User-Writable Path
// ID       : ebc72f42-d318-49b4-803b-039761ce5e89
// Severity : medium | Status: test | Domain: endpoint
// Tags     : attack.persistence, attack.execution
// Source   : detections/persistence/scheduled-task-suspicious-action.yml
(#event_simpleName=ProcessRollup2 AND ImageFileName=/\\schtasks\.exe$/i AND CommandLine=/\/create/i AND CommandLine=/(powershell|wscript|cscript|mshta|\\AppData\\|\\Temp\\|\\ProgramData\\|\\Users\\Public\\)/i)
  OR (#event_simpleName=ScheduledTaskRegistered AND TaskExecCommand=/(powershell|wscript|cscript|mshta|\\AppData\\|\\Temp\\|\\ProgramData\\|\\Users\\Public\\)/i)
| select([@timestamp, ComputerName, UserName, #event_simpleName, ParentBaseFileName, CommandLine, TaskName, TaskExecCommand])
| sort(@timestamp, order=desc)
