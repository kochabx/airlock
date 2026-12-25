package approval

import (
	"context"
	"errors"
	"fmt"
	"github.com/kochabx/airlock/internal/broker/plans"
	"regexp"
	"slices"
	"strings"
	"time"
	"uuid"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/iam"
)

// JIT access windows. A caller requests a window for itself (from the
// console or the gateway.request_access tool), choosing only values its
// GrantOptions allow; a reviewer with the approver role
// approves it (with TOTP when configured). While the window is active, the subject's write calls in
// its upstreams and resource scopes skip per-call approval, and every such call is
// recorded for forensics. Revocation or expiry restores per-call approval
// at once, including for plans created inside the window.

// pendingGrantTTL is how long a request waits for its second reviewer.
const pendingGrantTTL = 10 * time.Minute

// JIT waives per-call approval for calls an active window covers. It runs
// right after policy, so the forced forensics obligation is enforced by
// the forensics stage and the plan gate sees the waived decision. Windows
// never lift denials or multi-person quorums.
func JIT(grants plans.GrantStore, alwaysReviewSubjects []string) broker.Middleware {
	return func(next broker.Handler) broker.Handler {
		return func(ctx context.Context, call *broker.Call) (*broker.Result, error) {
			if call.Principal.AccountKind == broker.AccountKindService || slices.Contains(alwaysReviewSubjects, call.Principal.Subject) {
				if call.Access == broker.AccessWrite && call.Decision.Kind == broker.DecisionAllow {
					call.Decision.Kind = broker.DecisionRequireApproval
				}
				return next(ctx, call)
			}
			o := call.Decision.Obligations
			if grants == nil || call.Binding.Access != broker.AccessWrite ||
				call.Decision.Kind != broker.DecisionRequireApproval ||
				o.ApprovalQuorum > 1 {
				return next(ctx, call)
			}
			now := time.Now()
			list, err := activeGrants(ctx, grants, call.Principal.Subject, now)
			if err != nil {
				return next(ctx, call) // no window known: per-call approval stays
			}
			for _, g := range list {
				if g.Covers(call, now) {
					call.Decision.Kind = broker.DecisionAllow
					call.Decision.Obligations.ApprovalQuorum, call.Decision.Obligations.ApproverRoles = 0, nil
					call.Decision.Obligations.RecordForensics = true
					call.JITGrant = g.ID
					break
				}
			}
			return next(ctx, call)
		}
	}
}

// GrantDesk implements GrantDesk.
type GrantDesk struct {
	Store plans.GrantStore
	// Clock decides whether a window is live (nil: time.Now).
	Clock plans.Clock
	TOTP  *TOTP
	// MaxTTL caps a window (default 4 hours).
	MaxTTL time.Duration
	// Options derives what a requester may ask for from the configuration;
	// nil offers nothing, so every request is refused.
	Options func(broker.Principal) broker.GrantOptions
}

var _ broker.GrantDesk = GrantDesk{}

func (d GrantDesk) maxTTL() time.Duration {
	if d.MaxTTL > 0 {
		return d.MaxTTL
	}
	return defaultGrantMaxTTL
}

// defaultGrantMaxTTL caps an access window when GrantDesk.MaxTTL is unset.
const defaultGrantMaxTTL = 4 * time.Hour

// GrantOptions implements GrantDesk.
func (d GrantDesk) GrantOptions(ctx context.Context, requester broker.Principal) (broker.GrantOptions, error) {
	var opts broker.GrantOptions
	if d.Options != nil {
		opts = d.Options(requester)
	}
	opts.Subject = requester.Subject
	if opts.MaxTTLSeconds <= 0 || opts.MaxTTLSeconds > int(d.maxTTL()/time.Second) {
		opts.MaxTTLSeconds = int(d.maxTTL() / time.Second)
	}
	if opts.Upstreams == nil {
		opts.Upstreams = []string{}
	}
	for key, s := range opts.Scopes {
		if s.Values == nil {
			s.Values = []string{}
			opts.Scopes[key] = s
		}
	}
	return opts, nil
}

// namespaceName is a Kubernetes namespace name (RFC 1123 label).
var namespaceName = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
var scopeValuePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:@/*-]{0,127}$`)

// RequestGrant opens a pending window for the requester. Every value must
// come from the requester's GrantOptions; the server never trusts the form.
func (d GrantDesk) RequestGrant(ctx context.Context, r broker.GrantRequest, requester broker.Principal) (string, error) {
	opts, err := d.GrantOptions(ctx, requester)
	if err != nil {
		return "", err
	}
	ttl := time.Duration(r.TTLSeconds) * time.Second
	conflict := func(format string, args ...any) error {
		return fmt.Errorf("%w: "+format, append([]any{broker.ErrPlanConflict}, args...)...)
	}
	nonEmptyScopes := 0
	for _, vals := range r.Scopes {
		if len(vals) > 0 {
			nonEmptyScopes++
		}
	}
	switch {
	case requester.Subject == "":
		return "", conflict("the requester has no subject")
	case strings.TrimSpace(r.Reason) == "":
		return "", conflict("reason is required")
	case len(opts.Upstreams) == 0:
		return "", conflict("no upstream with available write tools")
	case nonEmptyScopes == 0 && len(r.Upstreams) == 0:
		return "", conflict("a window must name scopes or upstreams")
	case nonEmptyScopes > 0 && len(opts.Scopes) == 0:
		return "", conflict("no scoped write tools: name upstreams instead")
	case ttl < time.Minute || ttl > time.Duration(opts.MaxTTLSeconds)*time.Second:
		return "", conflict("ttl must be between 60 s and %d s", opts.MaxTTLSeconds)
	}
	if len(r.Upstreams) == 0 {
		r.Upstreams = opts.Upstreams
	}
	for _, u := range r.Upstreams {
		if !slices.Contains(opts.Upstreams, u) {
			return "", conflict("upstream %q is not available to %s", u, requester.Subject)
		}
	}
	var cleanScopes map[string][]string
	if nonEmptyScopes > 0 {
		cleanScopes = make(map[string][]string, nonEmptyScopes)
		for key, vals := range r.Scopes {
			if len(vals) == 0 {
				continue
			}
			opt, ok := opts.Scopes[key]
			if !ok {
				return "", conflict("scope %q has no scoped write tools", key)
			}
			for _, v := range vals {
				if opt.Open {
					if key == "namespace" && !namespaceName.MatchString(v) {
						return "", conflict("%q is not a valid namespace name", v)
					}
					if key != "namespace" && !scopeValuePattern.MatchString(v) {
						return "", conflict("%q is not a valid %s value", v, key)
					}
				} else if !slices.Contains(opt.Values, v) {
					return "", conflict("%s %q is not available to %s", key, v, requester.Subject)
				}
			}
			cleanScopes[key] = slices.Compact(slices.Sorted(slices.Values(vals)))
		}
	}
	now := d.Clock.Now()
	g, err := d.Store.CreateGrant(ctx, plans.Grant{
		ID: uuid.NewV7().String(), State: plans.GrantPending, Subject: requester.Subject,
		Scopes:     cleanScopes,
		Upstreams:  slices.Compact(slices.Sorted(slices.Values(r.Upstreams))),
		TTLSeconds: r.TTLSeconds, Reason: r.Reason, RequestedBy: requester.Subject,
		Created: now, Expires: now.Add(pendingGrantTTL),
	})
	return g.ID, err
}

func (d GrantDesk) ApproveGrant(ctx context.Context, id string, p broker.Principal, totp string) error {
	if !slices.Contains(p.SystemRoles, iam.RoleApprover) {
		return fmt.Errorf("%w: approver role required", broker.ErrReviewDenied)
	}
	check := func(g plans.Grant, now time.Time) error {
		switch {
		case g.Effective(now) != plans.GrantPending:
			return fmt.Errorf("%w: window is not pending", broker.ErrPlanConflict)
		case !grantReviewScope(g, p):
			return fmt.Errorf("%w: window exceeds approver scopes", broker.ErrReviewDenied)
		case p.Subject == g.RequestedBy || p.Subject == g.Subject:
			return fmt.Errorf("%w: requester and subject cannot approve their own window", broker.ErrReviewDenied)
		}
		return nil
	}
	pending, err := d.Store.GetGrant(ctx, id)
	if errors.Is(err, plans.ErrGrantUnavailable) {
		return fmt.Errorf("%w: %w", broker.ErrPlanNotFound, err)
	}
	if err != nil {
		return err
	}
	if err := check(pending, d.Clock.Now()); err != nil {
		return err
	}
	if err := d.TOTP.Verify(ctx, p.Subject, totp); err != nil {
		return err
	}
	_, err = d.Store.UpdateGrant(ctx, id, func(g *plans.Grant) error {
		now := d.Clock.Now()
		if err := check(*g, now); err != nil {
			return err
		}
		g.State, g.ApprovedBy, g.Expires = plans.GrantActive, p.Subject, now.Add(time.Duration(g.TTLSeconds)*time.Second)
		return nil
	})
	return err
}

func (d GrantDesk) RevokeGrant(ctx context.Context, id string, p broker.Principal) error {
	if !slices.Contains(p.SystemRoles, iam.RoleApprover) {
		return fmt.Errorf("%w: approver role required", broker.ErrReviewDenied)
	}
	return d.end(ctx, id, p, false)
}

// WithdrawGrant lets a requester end its own window early.
func (d GrantDesk) WithdrawGrant(ctx context.Context, id string, p broker.Principal) error {
	return d.end(ctx, id, p, true)
}

func (d GrantDesk) end(ctx context.Context, id string, p broker.Principal, ownOnly bool) error {
	_, err := d.Store.UpdateGrant(ctx, id, func(g *plans.Grant) error {
		if ownOnly && (p.Subject == "" || g.Subject != p.Subject) {
			return fmt.Errorf("%w: %w", broker.ErrPlanNotFound, plans.ErrGrantUnavailable)
		}
		if !ownOnly && !grantReviewScope(*g, p) {
			return fmt.Errorf("%w: window exceeds approver scopes", broker.ErrReviewDenied)
		}
		if state := g.Effective(d.Clock.Now()); state != plans.GrantPending && state != plans.GrantActive {
			return fmt.Errorf("%w: window already ended", broker.ErrPlanConflict)
		}
		g.State, g.RevokedBy = plans.GrantRevoked, p.Subject
		return nil
	})
	return err
}

func grantReviewScope(g plans.Grant, p broker.Principal) bool {
	targets := broker.CloneScopes(g.Scopes)
	if targets == nil {
		targets = map[string][]string{}
	}
	targets["upstream"] = g.Upstreams
	return plans.ReviewerCoversScopes(p.AllowedScopes, targets)
}

// MyGrants lists the requester's own windows, newest first.
func (d GrantDesk) MyGrants(ctx context.Context, p broker.Principal) ([]broker.GrantView, error) {
	if p.Subject == "" {
		return []broker.GrantView{}, nil
	}
	return d.list(ctx, p.Subject)
}

func (d GrantDesk) ListGrants(ctx context.Context) ([]broker.GrantView, error) {
	return d.list(ctx, "")
}

func (d GrantDesk) list(ctx context.Context, subject string) ([]broker.GrantView, error) {
	grants, err := d.Store.Grants(ctx, subject)
	if err != nil {
		return nil, err
	}
	now := d.Clock.Now()
	plans.SortGrants(grants, now)
	out := make([]broker.GrantView, 0, len(grants))
	for _, g := range grants {
		out = append(out, g.View(now))
	}
	return out, nil
}

func activeGrants(ctx context.Context, store plans.GrantStore, subject string, now time.Time) ([]plans.Grant, error) {
	if active, ok := store.(plans.ActiveGrantStore); ok {
		return active.ActiveGrants(ctx, subject, now)
	}
	return store.Grants(ctx, subject)
}
