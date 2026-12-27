// Title    : Suspicious Script Host Execution from Office or Browser Parent
// ID       : 4c4f224e-fc1e-425c-b343-6470a0f055b3
// Severity : high | Status: test | Domain: endpoint
// Tags     : attack.execution, attack.initial-access
// Source   : detections/execution/suspicious-script-host-execution.yml
#event_simpleName=ProcessRollup2
| in(field="ParentBaseFileName", values=["winword.exe","excel.exe","powerpnt.exe","outlook.exe","msedge.exe","chrome.exe","firefox.exe"], ignoreCase=true)
| ImageFileName=/\\(powershell|pwsh|wscript|cscript|mshta)\.exe$/i
| CommandLine=/(-enc|encodedcommand|-w\s+hidden|-windowstyle\s+hidden|https?:\/\/)/i
| select([@timestamp, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine, SHA256HashData])
| sort(@timestamp, order=desc)
