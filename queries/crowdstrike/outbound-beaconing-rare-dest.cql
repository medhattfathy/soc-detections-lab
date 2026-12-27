// Title    : Periodic Low-Jitter Outbound Beaconing to Rare External IP
// ID       : 88f957f5-5833-4cb0-a228-66d001fa0e57
// Severity : high | Status: experimental | Domain: network
// Tags     : attack.command-and-control
// Source   : detections/command-and-control/outbound-beaconing-rare-dest.yml
#event_simpleName=NetworkConnectIP4
| RemoteAddressIP4!=/^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|127\.)/
| RemotePort!=53 AND RemotePort!=123
| groupBy([ComputerName, RemoteAddressIP4, RemotePort], function=[count(as=ConnCount), count(field=ContextBaseFileName, as=ProcHits), collect([ContextBaseFileName], limit=5)], span=24h)
| ConnCount >= 20
| sort(ConnCount, order=desc)
