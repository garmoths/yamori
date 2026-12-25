package parse

import (
	"encoding/json"
	"net/netip"
	"strings"
	"time"

	"yamori/internal/event"
)

// Split returns the records of a line. AWS writes CloudTrail files to S3 as one object with a
// list of records; everything else is one record already.
func Split(format, line string) []string {
	if format != "cloudtrail" || !strings.HasPrefix(line, "{") || !strings.Contains(line[:min(len(line), 40)], `"Records"`) {
		return []string{line}
	}
	var file struct{ Records []json.RawMessage }
	if json.Unmarshal([]byte(line), &file) != nil || len(file.Records) == 0 {
		return []string{line}
	}
	out := make([]string, len(file.Records))
	for i, r := range file.Records {
		out[i] = string(r)
	}
	return out
}

// CloudTrail parses one AWS CloudTrail record.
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
