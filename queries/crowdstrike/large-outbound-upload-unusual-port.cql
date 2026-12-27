// Title    : Large Outbound Upload to External IP on Non-Standard Port
// ID       : 11357dea-6934-49c6-a934-80a30adbe5db
// Severity : high | Status: test | Domain: network
// Tags     : attack.exfiltration
// Source   : detections/exfiltration/large-outbound-upload-unusual-port.yml
// Falcon LogScale ingested FortiGate / NetFlow telemetry
(#Vendor="fortinet" OR #event_simpleName=NetworkConnectIP4)
| destIpAddr!=/^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[0-1])\.)/
| destPort!=80 AND destPort!=443
| groupBy([srcIpAddr, destIpAddr, destPort], function=[sum(sentBytes, as=TotalSentBytes), count(as=Sessions)], span=1h)
| TotalSentBytes >= 524288000
| sort(TotalSentBytes, order=desc)
