# Custom layer: toxic flows. A call is judged by what its session did before
# (input.facts.history, kept by the gateway without argument values):
#   - after any response in this session carried planted instructions, the
#     agent may no longer change anything;
#   - after a response had secrets or personal data redacted, every change
#     goes to a human first, even where it would normally run unreviewed.
# Reads are never affected, so investigation can continue.
package airlock.custom.session_taint

import rego.v1

default decision := {"decision": "allow", "reasons": [], "obligations": {}}

changes if input.access in {"write", "destructive"}

decision := {"decision": "deny", "reasons": ["session_saw_injection"], "obligations": {}} if {
	changes
	input.facts.history.injection
}

decision := {"decision": "require_approval", "reasons": ["session_saw_sensitive_data"], "obligations": {}} if {
	changes
	not input.facts.history.injection
	input.facts.history.redacted
}
