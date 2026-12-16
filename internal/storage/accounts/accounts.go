// Package accounts keeps the people who use airlock: console users with a
// password or an OIDC identity, their TOTP second factor and the API tokens
// they issue for themselves and their agents. It replaces identities,
// reviewers and adminToken in the configuration; everything lives in the
// plan database (SQLite or PostgreSQL), so replicas share it.
package accounts

import (
	"regexp"
	"slices"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/iam"
)

// The account types and errors are the broker's (see broker/accounts.go).
type (
	User    = iam.Account
	Profile = iam.AccountProfile
	Token   = iam.APIToken
)

const (
	SourceLocal = iam.AccountLocal
	SourceOIDC  = iam.AccountOIDC
	MinPassword = iam.MinPassword
	MaxPassword = iam.MaxPassword
)

// ValidUsername reports whether name can be a username (and subject).
func ValidUsername(name string) bool { return iam.ValidUsername(name) }

// TokenPrefix marks airlock API tokens, so they are easy to recognise in
// secret scanners and never confused with OIDC JWTs.
const TokenPrefix = "alk_"

var valuePattern = regexp.MustCompile(`^[A-Za-z0-9*][A-Za-z0-9._:@/*-]{0,127}$`)

func validPassword(p string) bool { return len(p) >= MinPassword && len(p) <= MaxPassword }

func validProfile(p Profile) bool {
	if len(p.Roles) > 64 || len(p.SystemRoles) > len(iam.SystemRoles) {
		return false
	}
	for _, role := range p.Roles {
		if !iam.ValidRoleName(role) {
			return false
		}
	}
	for _, role := range p.SystemRoles {
		if !iam.IsSystemRole(role) {
			return false
		}
	}
	for _, list := range [][]string{p.Environments} {
		if len(list) > 64 {
			return false
		}
		for _, v := range list {
			if !valuePattern.MatchString(v) {
				return false
			}
		}
	}
	if len(p.Scopes) > 32 {
		return false
	}
	for k, list := range p.Scopes {
		if !broker.ValidScopeKey(k) {
			return false
		}
		if len(list) > 64 {
			return false
		}
		for _, v := range list {
			if !valuePattern.MatchString(v) {
				return false
			}
		}
	}
	return (p.Tenant == "" || valuePattern.MatchString(p.Tenant)) &&
		(p.LarkOpenID == "" || valuePattern.MatchString(p.LarkOpenID))
}

// normalized drops duplicates and keeps nil lists/maps out of JSON.
func normalized(p Profile) Profile {
	clean := func(in []string) []string {
		out := []string{}
		for _, v := range in {
			if v != "" && !slices.Contains(out, v) {
				out = append(out, v)
			}
		}
		return out
	}
	p.SystemRoles = clean(p.SystemRoles)
	p.Roles, p.Environments = clean(p.Roles), clean(p.Environments)
	scopes := make(map[string][]string, len(p.Scopes))
	for k, list := range p.Scopes {
		cleaned := clean(list)
		if len(cleaned) == 0 {
			continue
		}
		if slices.Contains(cleaned, "*") {
			cleaned = []string{"*"}
		}
		scopes[k] = cleaned
	}
	p.Scopes = scopes
	return p
}
