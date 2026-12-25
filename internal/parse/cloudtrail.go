package parse

import (
	"net/netip"
	"time"

	"yamori/internal/event"
)

// CloudTrail parses one AWS CloudTrail record. Files that AWS writes to S3 hold many records
// in one object; split them first with: jq -c '.Records[]'
func CloudTrail(line string, now time.Time) (*event.Event, error) {
	ev, err := JSON(line, now)
	if err != nil {
		return nil, err
	}
	f := ev.Fields
	name, source := first(f, "eventName"), first(f, "eventSource")
	if name == "" || source == "" || ev.Time.IsZero() {
		return nil, ErrFormat
	}
	ev.Source = event.LogSource{Product: "aws", Service: "cloudtrail"}
	ev.Host = "aws"
	if id := first(f, "recipientAccountId", "userIdentity.accountId"); id != "" {
		ev.Host = "aws:" + id
	}
	user := first(f, "userIdentity.userName", "userIdentity.sessionContext.sessionIssuer.userName", "userIdentity.arn", "userIdentity.type")
	ip := first(f, "sourceIPAddress")
	ev.Message = name + " by " + user + " from " + ip
	f["action"], f["user"] = name, user
	if _, err := netip.ParseAddr(ip); err == nil { // calls by AWS services carry a host name
		f["src_ip"] = ip
	}
	f["outcome"] = "success"
	if first(f, "errorCode", "errorMessage") != "" || first(f, "responseElements.ConsoleLogin") == "Failure" {
		f["outcome"] = "failure"
		ev.Message += " failed"
	}
	return ev, nil
}
