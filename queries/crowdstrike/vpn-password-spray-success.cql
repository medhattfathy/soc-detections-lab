// Title    : VPN or Identity Password Spraying Followed by Successful Sign-In
// ID       : 6594fab0-b9c9-4b9d-91c0-02c0df7b5351
// Severity : critical | Status: test | Domain: identity
// Tags     : attack.initial-access, attack.credential-access
// Source   : detections/initial-access/vpn-password-spray-success.yml
// Falcon Identity / Next-Gen SIEM sign-in correlation
#event_simpleName=/(UserLogonFailed|UserLogon|IdpAuthEvent)/
| groupBy([RemoteAddressIP4], function=[
    count(condition=Result="failure", as=FailCount),
    count(field=UserName, distinct=true, condition=Result="failure", as=DistinctFailedUsers),
    collect([UserName], condition=Result="success", limit=10, as=SucceededUsers)
  ], span=30m)
| DistinctFailedUsers >= 8 AND FailCount >= 10
| array:length("SucceededUsers") >= 1
| sort(FailCount, order=desc)
