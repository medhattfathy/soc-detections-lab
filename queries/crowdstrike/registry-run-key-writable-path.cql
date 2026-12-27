// Title    : Registry Run Key Persistence Pointing to Writable Path or Script
// ID       : 205bfad6-d351-4424-87b3-d0e7402d3d50
// Severity : medium | Status: test | Domain: endpoint
// Tags     : attack.persistence
// Source   : detections/persistence/registry-run-key-writable-path.yml
#event_simpleName=/(AsepValueUpdate|RegGenericValueUpdate)/
| RegObjectName=/\\CurrentVersion\\Run(Once)?/i
| RegStringValue=/(\\AppData\\|\\Temp\\|\\ProgramData\\|\\Users\\Public\\|powershell|wscript|cscript|mshta)/i
| !RegStringValue=/(OneDrive|Teams|Slack|Zoom)/i
| select([@timestamp, ComputerName, UserName, RegObjectName, RegValueName, RegStringValue, ImageFileName])
| sort(@timestamp, order=desc)
