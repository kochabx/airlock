package airlock.custom.command_grants

import rego.v1

fixture_grants := [
	{
		"roles": ["sre"], "environments": ["staging"], "assetGlob": "*-stg-*",
		"program": "systemctl", "subcommands": ["status", "is-active", "restart"], "argPatterns": ["*.service"],
		"flags": ["q"], "longFlags": ["no-pager"], "effect": "allow",
	},
	{
		"roles": ["sre"], "environments": ["production"], "assetGlob": "orders-prod-*",
		"program": "systemctl", "subcommands": ["restart"], "argPatterns": ["orders*.service"], "effect": "require_approval",
	},
	{"program": "uptime", "effect": "allow"},
]

shell(program, args, flags) := {"commands": [{"program": program, "positionalArgs": args, "flags": flags, "longFlags": []}]}

call(roles, env, asset, sh) := {"roles": roles, "env": env, "facts": {"asset": {"id": asset}, "shell": sh}}

d(c) := x if {
	x := decision.decision with input as c with data.settings.commandGrants as fixture_grants
}

test_template_covers_many_services if {
	d(call(["sre"], "staging", "orders-stg-01", shell("systemctl", ["restart", "orders.service"], []))) == "allow"
	d(call(["sre"], "staging", "web-stg-07", shell("systemctl", ["status", "nginx.service"], ["q"]))) == "allow"
	d(call(["sre"], "staging", "web-stg-07", shell("systemctl", ["is-active", "redis.service"], []))) == "allow"
}

test_production_restart_needs_approval if {
	d(call(["sre"], "production", "orders-prod-01", shell("systemctl", ["restart", "orders-api.service"], []))) == "require_approval"
}

test_wrong_role_environment_or_asset_denied if {
	d(call(["dev"], "staging", "orders-stg-01", shell("systemctl", ["restart", "orders.service"], []))) == "deny"
	d(call(["sre"], "production", "orders-stg-01", shell("systemctl", ["status", "orders.service"], []))) == "deny"
	d(call(["sre"], "production", "payments-prod-01", shell("systemctl", ["restart", "orders.service"], []))) == "deny"
}

test_unlisted_subcommand_or_service_denied if {
	d(call(["sre"], "staging", "orders-stg-01", shell("systemctl", ["stop", "orders.service"], []))) == "deny"
	d(call(["sre"], "staging", "orders-stg-01", shell("systemctl", ["restart", "orders"], []))) == "deny"
	d(call(["sre"], "production", "orders-prod-01", shell("systemctl", ["restart", "payments.service"], []))) == "deny"
}

test_argument_tricks_denied if {
	d(call(["sre"], "staging", "orders-stg-01", shell("systemctl", ["restart", "../../etc/x.service"], []))) == "deny"
	d(call(["sre"], "staging", "orders-stg-01", shell("systemctl", ["restart", "a.service", "b.service"], []))) == "deny"
	d(call(["sre"], "staging", "orders-stg-01", shell("systemctl", ["restart", "-.service"], []))) == "deny"
	d(call(["sre"], "staging", "orders-stg-01", shell("systemctl", ["restart"], []))) == "deny"
}

test_unlisted_flags_denied if {
	d(call(["sre"], "staging", "orders-stg-01", shell("systemctl", ["restart", "orders.service"], ["f"]))) == "deny"
	d(call(["sre"], "staging", "orders-stg-01", {"commands": [{"program": "systemctl", "positionalArgs": ["status", "x.service"], "flags": [], "longFlags": ["host"]}]})) == "deny"
}

test_structure_denied if {
	base := shell("systemctl", ["status", "orders.service"], [])
	d(call(["sre"], "staging", "orders-stg-01", object.union(base, {"hasRedirect": true}))) == "deny"
	d(call(["sre"], "staging", "orders-stg-01", object.union(base, {"hasPipe": true}))) == "deny"
	d(call(["sre"], "staging", "orders-stg-01", object.union(base, {"hasGlob": true}))) == "deny"
	d(call(["sre"], "staging", "orders-stg-01", object.union(base, {"hasEnvOverride": true}))) == "deny"
	chained := {"commands": [base.commands[0], {"program": "rm", "positionalArgs": ["-rf", "/"], "flags": [], "longFlags": []}], "hasChainOp": true}
	d(call(["sre"], "staging", "orders-stg-01", chained)) == "deny"
}

test_open_grant_and_non_shell if {
	d(call([], "production", "anything", shell("uptime", [], []))) == "allow"
	d(call([], "production", "anything", shell("uptime", ["now"], []))) == "deny"
	decision.decision == "allow" with input as {"facts": {}} with data.settings.commandGrants as fixture_grants
}
