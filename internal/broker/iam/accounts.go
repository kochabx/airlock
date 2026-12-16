package iam

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"time"

	"github.com/kochabx/airlock/internal/broker"
)

// Accounts are the people who use the gateway: console users with a local
// password or an OIDC identity, their TOTP second factor, and the API
// tokens they issue for themselves and their agents. internal/storage/accounts
// stores them; ingress serves sign-in and administration through the
// AccountAuthenticator, AccountDirectory, AccountBootstrap, AccountSecurity
// and TokenManager ports.

// Built-in management roles understood by the gateway.
const (
	RoleAdmin      = "admin"
	RoleApprover   = "approver"
	RoleAuditor    = "auditor"
	RoleBreakGlass = "break-glass"
)

// SystemRoles are the management roles; service accounts never hold them.
var SystemRoles = []string{RoleAdmin, RoleApprover, RoleAuditor, RoleBreakGlass}

// IsSystemRole reports whether role is one of SystemRoles.
func IsSystemRole(role string) bool { return slices.Contains(SystemRoles, role) }

type AccountKind = broker.AccountKind

const (
	AccountKindUser    = broker.AccountKindUser
	AccountKindService = broker.AccountKindService
)

// Account sources.
const (
	AccountLocal = "local" // username and password, managed in the console
	AccountOIDC  = "oidc"  // created at first SSO login; grants come from oidc.groups
)

// MinPassword and MaxPassword bound local passwords (bcrypt reads 72 bytes).
const (
	MinPassword = 10
	MaxPassword = 72
)

// Account errors callers branch on.
var (
	ErrAccountNotFound   = errors.New("user not found")
	ErrAccountExists     = errors.New("user already exists")
	ErrBadCredentials    = errors.New("invalid username or password")
	ErrSetupDone         = errors.New("airlock is already initialized")
	ErrAccountInvalid    = errors.New("invalid account data")
	ErrTOTPEnrolled      = errors.New("TOTP is already enrolled")
	ErrTOTPUnavailable   = errors.New("TOTP enrollment requires secretKey")
	ErrAccountSource     = errors.New("a local user with this name exists")
	ErrAPITokenInvalid   = errors.New("API token invalid, expired or revoked")
	ErrAccountValueInUse = errors.New("value is already used by another user")
	ErrLastAdmin         = errors.New("cannot remove, disable or delete the last active admin")
	ErrAccountDeleted    = fmt.Errorf("%w: account was deleted", ErrAccountNotFound)
)

// AccountProfile is what a user may do: the same fields an OIDC group grants.
type AccountProfile struct {
	SystemRoles   []string `json:"systemRoles"`
	Roles        []string `json:"roles"`
	Tenant       string   `json:"tenant"`
	Environments []string `json:"environments"`
	// Scopes limits scoped tools per dimension; empty or "*" places no limit.
	Scopes map[string][]string `json:"scopes"`
	// LarkOpenID is the Feishu/Lark open_id whose card clicks act as this user.
	LarkOpenID string `json:"larkOpenId"`
}

// Account is one user. Secrets (password hash, TOTP key) never leave the
// store through this type.
type Account struct {
	Username string      `json:"username"`
	Kind     AccountKind `json:"kind"`
	Source   string      `json:"source"`
	AccountProfile
	Disabled           bool      `json:"disabled"`
	MustChangePassword bool      `json:"mustChangePassword"`
	TOTPEnrolled       bool      `json:"totpEnrolled"`
	Created            time.Time `json:"created"`
	Updated            time.Time `json:"updated"`
	// Generation changes whenever existing sessions must end: password
	// change, TOTP reset, disabling.
	Generation int64 `json:"-"`
}

// Principal is the identity a user's sessions and tokens act as.
func (u Account) Principal(agent string) broker.Principal {
	p := broker.Principal{
		Subject: u.Username, Agent: agent, Tenant: u.Tenant, AccountKind: u.Kind,
		Roles:       slices.Clone(u.Roles),
		AllowedEnvs: slices.Clone(u.Environments), AllowedScopes: broker.CloneScopes(u.Scopes),
	}
	if u.Kind != AccountKindService {
		p.SystemRoles = slices.Clone(u.SystemRoles)
	}
	if p.Agent == "" {
		p.Agent = u.Username
	}
	if len(p.AllowedEnvs) == 1 {
		p.Environment = p.AllowedEnvs[0]
	}
	return p
}

// HasRole reports whether the user holds role.
func (u Account) HasRole(role string) bool {
	if IsSystemRole(role) {
		return u.Kind != AccountKindService && slices.Contains(u.SystemRoles, role)
	}
	return slices.Contains(u.Roles, role)
}

// APIToken is an API token's metadata; the secret is shown once at issue.
type APIToken struct {
	ID       string     `json:"id"`
	Owner    string     `json:"owner"`
	Name     string     `json:"name"`
	Expires  *time.Time `json:"expires,omitempty"`
	LastUsed *time.Time `json:"lastUsed,omitempty"`
	Revoked  *time.Time `json:"revoked,omitempty"`
	Created  time.Time  `json:"created"`
}

// Active reports whether the token still authenticates at now.
func (t APIToken) Active(now time.Time) bool {
	return t.Revoked == nil && (t.Expires == nil || now.Before(*t.Expires))
}

var usernamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{0,127}$`)

// ValidUsername reports whether name can be a username (and subject).
func ValidUsername(name string) bool { return usernamePattern.MatchString(name) }

// AccountAuthenticator signs users in and keeps their sessions honest.
type AccountAuthenticator interface {
	Get(ctx context.Context, username string) (Account, error)
	CheckPassword(ctx context.Context, username, password string) (Account, error)
	SetPassword(ctx context.Context, username, password string, mustChange bool) (Account, error)
	// EndSessions revokes every console session of a user (sign-out).
	EndSessions(ctx context.Context, username string) error
	// UpsertOIDC records an SSO user with the grants their groups give.
	UpsertOIDC(ctx context.Context, username string, grants AccountProfile) (Account, error)
}

// AccountDirectory is the administrator's view of users.
type AccountDirectory interface {
	Get(ctx context.Context, username string) (Account, error)
	List(ctx context.Context) ([]Account, error)
	// CreateUser adds a local user with a temporary password, disabled from
	// the start when disabled (one transaction: never briefly enabled).
	CreateUser(ctx context.Context, username string, p AccountProfile, disabled bool) (Account, string, error)
	CreateService(ctx context.Context, username string, p AccountProfile, disabled bool) (Account, error)
	Update(ctx context.Context, username string, p AccountProfile, disabled bool) (Account, error)
	Delete(ctx context.Context, username string) error
	ResetPassword(ctx context.Context, username string) (string, error)
}

// AccountBootstrap creates the first administrator, once per store, with a
// one-time setup token that replicas share through the store.
type AccountBootstrap interface {
	// NeedsSetup reports whether the first administrator does not exist.
	NeedsSetup(ctx context.Context) (bool, error)
	// IssueSetupToken stores token (as a hash) for ttl unless a live token
	// exists already, and reports whether it did.
	IssueSetupToken(ctx context.Context, token string, ttl time.Duration) (bool, error)
	// CheckSetupToken reports whether token is the live setup token.
	CheckSetupToken(ctx context.Context, token string) (bool, error)
	// Bootstrap creates the administrator and retires the setup token.
	Bootstrap(ctx context.Context, username, password string) (Account, error)
}

// AccountSecurity manages second factors.
type AccountSecurity interface {
	// CanEnrollTOTP reports whether TOTP keys can be stored (an encryption
	// key is configured); the console checks it before offering a key.
	CanEnrollTOTP() bool
	EnrollTOTP(ctx context.Context, username string, key []byte) error
	ResetTOTP(ctx context.Context, username string) error
}

// TokenManager issues and revokes API tokens.
type TokenManager interface {
	IssueToken(ctx context.Context, owner, name string, ttl time.Duration) (APIToken, string, error)
	// Tokens lists owner's tokens, or everyone's for an empty owner;
	// RevokeToken likewise matches only owner's tokens unless owner is empty.
	Tokens(ctx context.Context, owner string) ([]APIToken, error)
	RevokeToken(ctx context.Context, id, owner string) (APIToken, error)
	DeleteToken(ctx context.Context, id, owner string) error
}

// AccountStore is the durable account, TOTP, and API token repository.
type AccountStore interface {
	AccountAuthenticator
	AccountDirectory
	AccountBootstrap
	AccountSecurity
	TokenManager
	ChangeStore
	Lookup(ctx context.Context, username string) (Account, error)
	ByLarkOpenID(ctx context.Context, openID string) (Account, error)
	ReplaceSetupToken(ctx context.Context, token string, ttl time.Duration) error
	Create(ctx context.Context, username string, p AccountProfile) (Account, string, error)
	TOTPKey(ctx context.Context, username string) ([]byte, error)
	Authenticate(ctx context.Context, raw string) (Account, APIToken, error)
}
