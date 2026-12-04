// Package accounts keeps the people who use airlock: console users with a
// password or an OIDC identity, their TOTP second factor and the API tokens
// they issue for themselves and their agents. It replaces identities,
// reviewers and adminToken in the configuration; everything lives in the
// plan database (SQLite or PostgreSQL), so replicas share it.
package accounts

import (
	"regexp"
	"slices"

	"airlock/internal/broker"
)

// Built-in roles. RoleAdmin manages users and the gateway; RoleApprover
// opens the review routes (plans and JIT windows). Other roles are free
// text that exports and approval rules refer to.
const (
	RoleAdmin    = "admin"
	RoleApprover = "approver"
)

// The account types and errors are the broker's (see broker/accounts.go).
type (
	User    = broker.Account
	Profile = broker.AccountProfile
	Token   = broker.APIToken
)

const (
	SourceLocal = broker.AccountLocal
	SourceOIDC  = broker.AccountOIDC
	MinPassword = broker.MinPassword
	MaxPassword = broker.MaxPassword
)

var (
	ErrNotFound       = broker.ErrAccountNotFound
	ErrExists         = broker.ErrAccountExists
	ErrBadCredentials = broker.ErrBadCredentials
	ErrSetupDone      = broker.ErrSetupDone
	ErrInvalid        = broker.ErrAccountInvalid
	ErrEnrolled       = broker.ErrTOTPEnrolled
	ErrSourceConflict = broker.ErrAccountSource
	ErrTokenInvalid   = broker.ErrAPITokenInvalid
	ErrInUse          = broker.ErrAccountValueInUse
)

// ValidUsername reports whether name can be a username (and subject).
func ValidUsername(name string) bool { return broker.ValidUsername(name) }

// TokenPrefix marks airlock API tokens, so they are easy to recognise in
// secret scanners and never confused with OIDC JWTs.
const TokenPrefix = "alk_"

var valuePattern = regexp.MustCompile(`^[A-Za-z0-9*][A-Za-z0-9._:@/*-]{0,127}$`)

func validPassword(p string) bool { return len(p) >= MinPassword && len(p) <= MaxPassword }

func validProfile(p Profile) bool {
	for _, list := range [][]string{p.Roles, p.Environments, p.Namespaces, p.CertCNs} {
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

// normalized drops duplicates and keeps nil lists out of JSON.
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
	p.Roles, p.Environments = clean(p.Roles), clean(p.Environments)
	p.Namespaces, p.CertCNs = clean(p.Namespaces), clean(p.CertCNs)
	if slices.Contains(p.Namespaces, "*") {
		p.Namespaces = []string{"*"}
	}
	return p
}
