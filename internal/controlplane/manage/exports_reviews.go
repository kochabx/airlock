package manage

import (
	"context"
	"errors"
	"log/slog"

	"github.com/kochabx/airlock/internal/broker"
	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/controlplane"
)

// ReviewService manages tool descriptor reviews, approvals, and rejections.
type ReviewService struct {
	Store       brokercp.ReviewStore
	VerifyTOTP  func(ctx context.Context, subject, code string) error
	HasTOTP     func() bool
	LiveRules   func() []controlplane.Rule
	RequestSync func(reason string, kinds ...brokercp.PendingKind)
	Logger      *slog.Logger
}

// List returns recorded descriptors in one state (all when empty),
// each annotated with the matching live exposure rule.
func (s *ReviewService) List(ctx context.Context, state string) ([]brokercp.ToolReview, error) {
	if s.Store == nil {
		return nil, errors.New("tool review needs rules and an approval store")
	}
	reviews, err := s.Store.List(ctx, brokercp.ReviewState(state))
	if err != nil {
		return nil, err
	}
	if s.LiveRules != nil {
		AnnotateRules(s.LiveRules(), reviews)
	}
	return reviews, nil
}

// AnnotateRules attaches the matching exposure rule to each review record.
func AnnotateRules(rules []controlplane.Rule, reviews []brokercp.ToolReview) {
	for i, r := range reviews {
		index := controlplane.MatchingRule(rules, r.Upstream, r.Tool)
		if index == 0 {
			continue
		}
		rule := rules[index-1]
		reviews[i].Rule = &brokercp.ReviewRule{
			Index: index, Name: rule.Name, Access: rule.Access, Approval: rule.Approval,
			Exposed: rule.ExposedName(r.Tool),
		}
	}
}

// Approve exposes a pending descriptor after checking the reviewer's TOTP
// and schedules a runtime sync.
func (s *ReviewService) Approve(ctx context.Context, id string, p broker.Principal, totp string) (brokercp.ToolReview, error) {
	if s.Store == nil {
		return brokercp.ToolReview{}, errors.New("tool review needs rules and an approval store")
	}
	if _, err := s.Store.Get(ctx, id); err != nil {
		return brokercp.ToolReview{}, err
	}
	result, err := s.ApproveBatch(ctx, []string{id}, p, totp)
	if reason, failed := result.Failed[id]; failed {
		if reason == brokercp.ErrReviewNotFound.Error() {
			return brokercp.ToolReview{}, brokercp.ErrReviewNotFound
		}
		return brokercp.ToolReview{}, brokercp.ErrReviewConflict
	}
	if len(result.Approved) == 0 {
		return brokercp.ToolReview{}, err
	}
	return result.Approved[0], err
}

// ApproveBatch approves several descriptors with one TOTP code and schedules
// one runtime sync.
func (s *ReviewService) ApproveBatch(
	ctx context.Context,
	ids []string,
	p broker.Principal,
	totp string,
) (brokercp.ReviewBatch, error) {
	out := brokercp.ReviewBatch{Approved: []brokercp.ToolReview{}, Failed: map[string]string{}}
	if s.Store == nil {
		return out, errors.New("tool review needs rules and an approval store")
	}
	if s.HasTOTP == nil || !s.HasTOTP() || s.VerifyTOTP == nil {
		return out, broker.ErrTOTPInvalid
	}
	if err := s.VerifyTOTP(ctx, p.Subject, totp); err != nil {
		return out, err
	}
	for i, id := range ids {
		entry, err := s.Store.Approve(ctx, id, p.Subject)
		switch {
		case errors.Is(err, brokercp.ErrReviewNotFound), errors.Is(err, brokercp.ErrReviewConflict):
			out.Failed[id] = err.Error()
		case err != nil:
			if len(out.Approved) == 0 {
				return out, err
			}
			if s.Logger != nil {
				s.Logger.Warn("bulk tool review partially saved", "error", err)
			}
			for _, remaining := range ids[i:] {
				out.Failed[remaining] = "tool review store unavailable"
			}
			s.syncExports()
			return out, nil
		default:
			out.Approved = append(out.Approved, entry)
		}
	}
	if len(out.Approved) == 0 {
		return out, nil
	}
	s.syncExports()
	return out, nil
}

// Reject withholds a pending descriptor or withdraws an approved one.
func (s *ReviewService) Reject(ctx context.Context, id string, p broker.Principal) (brokercp.ToolReview, error) {
	if s.Store == nil {
		return brokercp.ToolReview{}, errors.New("tool review needs rules and an approval store")
	}
	entry, err := s.Store.Reject(ctx, id, p.Subject)
	if err != nil {
		return entry, err
	}
	s.syncExports()
	return entry, nil
}

func (s *ReviewService) syncExports() {
	if s.RequestSync != nil {
		s.RequestSync(brokercp.DomainExports, brokercp.PendingExports)
	}
}
