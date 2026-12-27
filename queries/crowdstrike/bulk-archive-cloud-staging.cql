// Title    : Bulk Archive Creation Followed by Unapproved Transfer Utility
// ID       : caf792d3-223c-428c-9c74-8befd8a2e1a1
// Severity : high | Status: experimental | Domain: endpoint
// Tags     : attack.exfiltration, attack.collection
// Source   : detections/exfiltration/bulk-archive-cloud-staging.yml
#event_simpleName=ProcessRollup2
| ImageFileName=/\\(rclone|megacmd|winscp|filezilla)\.exe$/i
  OR (ImageFileName=/\\(7z|rar)\.exe$/i AND CommandLine=/(\s-?a\s|\\Temp\\|\\ProgramData\\|\\Users\\Public\\)/i)
| groupBy([ComputerName, UserName], function=[count(as=Events), count(field=ImageFileName, distinct=true, as=DistinctTools), collect([ImageFileName, CommandLine], limit=10)], span=60m)
| DistinctTools >= 2
| sort(Events, order=desc)
