# Custom layer: shell tools may only run commands that match a grant
# template. Custom layers can deny or raise approval, never allow on their own.
#
# A grant (data.settings.commandGrants[_]) is:
#   roles:         caller needs one of these roles (omit for any)
#   environments:  asset environment must be one of these (omit for any)
#   assetGlob:     glob over the inventory asset ID (omit for any)
#   program:       the program name, after path and quoting are normalized
#   subcommands:   allowed first positional argument (omit for none)
#   argPatterns:   globs for the remaining positional arguments, one each
#   flags:         allowed short flags; longFlags: allowed long flags
#   effect:        "allow" or "require_approval"
package airlock.custom.command_grants

import rego.v1

default decision := {"decision": "allow", "reasons": [], "obligations": {}}

shell_call if input.facts.shell

decision := {"decision": "deny", "reasons": ["command_not_granted"], "obligations": {}} if {
	shell_call
	not granted
}

decision := {"decision": "require_approval", "reasons": ["command_grant_requires_approval"], "obligations": {}} if {
	shell_call
	granted
	not allowed_without_approval
}

default grants := []

grants := data.settings.commandGrants

granted if count(matching) > 0

# Any matching grant with effect allow lets the command run without review.
allowed_without_approval if {
	some grant in matching
	object.get(grant, "effect", "allow") == "allow"
}

# A granted command is a single simple command: no chains, pipes,
# redirects, subshells, background jobs, environment overrides or globs.
simple if {
	shell := input.facts.shell
	count(shell.commands) == 1
	not shell.hasChainOp
	not shell.hasPipe
	not shell.hasRedirect
	not shell.hasSubshell
	not shell.hasBackground
	not shell.hasEnvOverride
	not shell.hasGlob
}

matching contains grant if {
	simple
	command := input.facts.shell.commands[0]
	some grant in grants
	command.program == grant.program
	role_allowed(grant)
	environment_allowed(grant)
	asset_allowed(grant)
	flags_allowed(grant, command)
	args_allowed(grant, command.positionalArgs)
}

role_allowed(grant) if not grant.roles

role_allowed(grant) if {
	some role in grant.roles
	role in input.roles
}

environment_allowed(grant) if not grant.environments

environment_allowed(grant) if lower(input.env) in {lower(e) | some e in grant.environments}

asset_allowed(grant) if not grant.assetGlob

asset_allowed(grant) if glob.match(grant.assetGlob, ["/"], input.facts.asset.id)

flags_allowed(grant, command) if {
	every flag in command.flags {
		flag in object.get(grant, "flags", [])
	}
	every flag in command.longFlags {
		flag in object.get(grant, "longFlags", [])
	}
}

# With subcommands, the first positional argument must be one of them and
# the rest match argPatterns one to one.
args_allowed(grant, args) if {
	grant.subcommands
	count(args) == count(object.get(grant, "argPatterns", [])) + 1
	args[0] in grant.subcommands
	every i, pattern in object.get(grant, "argPatterns", []) {
		safe_glob_match(pattern, args[i + 1])
	}
}

args_allowed(grant, args) if {
	not grant.subcommands
	count(args) == count(object.get(grant, "argPatterns", []))
	every i, pattern in object.get(grant, "argPatterns", []) {
		safe_glob_match(pattern, args[i])
	}
}

# Arguments never contain path separators or start with a dash, so a pattern
# such as *.service cannot match ../x.service or --force.
safe_glob_match(pattern, arg) if {
	not startswith(arg, "-")
	not contains(arg, "/")
	glob.match(pattern, ["/"], arg)
}
