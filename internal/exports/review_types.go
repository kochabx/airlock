package exports

import "airlock/internal/broker"

// The review types live in broker, so ingress can serve them.
type (
	Review      = broker.ToolReview
	ReviewState = broker.ReviewState
)

const (
	ReviewPending    = broker.ReviewPending
	ReviewApproved   = broker.ReviewApproved
	ReviewRejected   = broker.ReviewRejected
	ReviewSuperseded = broker.ReviewSuperseded
)

var (
	ErrReviewNotFound = broker.ErrReviewNotFound
	ErrReviewConflict = broker.ErrReviewConflict
)
