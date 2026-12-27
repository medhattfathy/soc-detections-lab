// Title    : Suspicious Mailbox Forwarding or Hiding Inbox Rule Created
// ID       : e9fd6957-84c6-4123-9237-80e0c38580c2
// Severity : high | Status: experimental | Domain: cloud
// Tags     : attack.persistence, attack.exfiltration
// Source   : detections/persistence/suspicious-inbox-forwarding-rule.yml
// Falcon Next-Gen SIEM / M365 SaaS audit logs
#Vendor="microsoft" AND (#event.module="office365" OR Workload="Exchange")
| in(field="Operation", values=["New-InboxRule","Set-InboxRule","Set-Mailbox","Enable-InboxRule"], ignoreCase=true)
| Parameters=/(ForwardTo|ForwardAsAttachmentTo|RedirectTo|DeleteMessage|MoveToFolder|RSS Subscriptions)/i
| select([@timestamp, UserId, Operation, ClientIP, Parameters])
| sort(@timestamp, order=desc)
