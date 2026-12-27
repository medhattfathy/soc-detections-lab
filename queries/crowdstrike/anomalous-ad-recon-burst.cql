// Title    : Anomalous Active Directory Reconnaissance Command Burst
// ID       : 55f4a18f-2878-4126-97fa-ca430aae1b2b
// Severity : medium | Status: test | Domain: endpoint
// Tags     : attack.discovery
// Source   : detections/discovery/anomalous-ad-recon-burst.yml
#event_simpleName=ProcessRollup2
| ImageFileName=/\\(net|net1|nltest|dsquery|whoami|quser)\.exe$/i
| CommandLine=/(domain admins|enterprise admins|\/domain|domain_trusts|dclist|\/all|\/groups)/i
| groupBy([ComputerName, UserName], function=[count(as=CmdCount), count(field=ImageFileName, distinct=true, as=DistinctTools), collect([CommandLine], limit=12)], span=5m)
| DistinctTools >= 3 OR CmdCount >= 6
| sort(CmdCount, order=desc)
