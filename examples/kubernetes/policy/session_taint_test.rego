package airlock.custom.session_taint

import rego.v1

call(access, history) := {"access": access, "facts": {"history": history}}

clean := {"calls": [], "redacted": false, "injection": false}

redacted := {"calls": [{"tool": "k8s.secrets_get", "access": "read", "outcome": "success", "redacted": true, "injection": false}], "redacted": true, "injection": false}

injected := {"calls": [{"tool": "k8s.pods_log", "access": "read", "outcome": "success", "redacted": false, "injection": true}], "redacted": true, "injection": true}

d(c) := x if {
	x := decision.decision with input as c
}

test_clean_session_unaffected if {
	d(call("write", clean)) == "allow"
	d({"access": "write", "facts": {}}) == "allow"
}

test_reads_always_continue if {
	d(call("read", redacted)) == "allow"
	d(call("read", injected)) == "allow"
}

test_write_after_sensitive_read_needs_review if {
	d(call("write", redacted)) == "require_approval"
	d(call("destructive", redacted)) == "require_approval"
}

test_write_after_injection_denied if {
	d(call("write", injected)) == "deny"
	r := decision.reasons with input as call("write", injected)
	r == ["session_saw_injection"]
}
