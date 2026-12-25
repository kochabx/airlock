package approval

import (
	"context"
	"log/slog"
	"time"

	"github.com/kochabx/airlock/internal/broker/plans"
)

// Expirer moves plans past their expiry to Expired on a timer, so channels
// hear about expiry even when nobody asks for the plan again.
type Expirer struct {
	Store    plans.Store
	Interval time.Duration
	Logger   *slog.Logger
	Clock    plans.Clock
}

// sweepEvery is how often the Expirer also deletes ended plans and windows.
const sweepEvery = 10 * time.Minute

func (e Expirer) Run(ctx context.Context) {
	if e.Interval <= 0 {
		return
	}
	logger := e.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	ticker := time.NewTicker(e.Interval)
	defer ticker.Stop()
	var swept time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			now := e.Clock.Now()
			if moved, err := e.Store.Expire(ctx, now); err != nil {
				logger.Warn("plan expiry sweep failed", "error", err)
			} else if len(moved) > 0 {
				logger.Info("plans expired", "count", len(moved))
			}
			if now.Sub(swept) >= sweepEvery {
				swept = now
				if n, err := e.Store.Sweep(ctx, now); err != nil {
					logger.Warn("plan retention sweep failed", "error", err)
				} else if n > 0 {
					logger.Info("ended plans and windows removed", "count", n)
				}
			}
		}
	}
}

// Reconciler settles plans whose execution outcome is Unknown by asking the
// connector that ran them. It never re-executes a plan.
type Reconciler struct {
	Store    plans.Store
	Status   func(ctx context.Context, plan plans.Plan) (plans.State, error)
	Interval time.Duration
	Logger   *slog.Logger
}

// reconcileProbeTimeout bounds one plan's status probe.
const reconcileProbeTimeout = 30 * time.Second

// reconcilePage is how many Unknown plans one List call returns.
const reconcilePage = 100

// Once checks every Unknown plan one time, newest first, paging backwards
// so plans that cannot be settled yet never hide older ones.
func (r Reconciler) Once(ctx context.Context) {
	logger := r.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	var before time.Time
	for ctx.Err() == nil {
		pending, err := r.Store.List(ctx, plans.Filter{State: plans.Unknown, CreatedBefore: before, Limit: reconcilePage})
		if err != nil {
			logger.Warn("reconcile list failed", "error", err)
			return
		}
		for _, plan := range pending {
			// One slow upstream must not stall the whole sweep.
			pctx, cancel := context.WithTimeout(ctx, reconcileProbeTimeout)
			state, err := r.Status(pctx, plan)
			cancel()
			if err != nil || (state != plans.Succeeded && state != plans.Failed) {
				continue
			}
			if err := r.Store.Resolve(ctx, plan.ID, state, plan.ExecutionID); err == nil {
				logger.Info("plan reconciled", "plan_id", plan.ID, "state", state)
			}
		}
		if len(pending) < reconcilePage {
			return
		}
		before = pending[0].Created // List returns oldest first
	}
}

func (r Reconciler) Run(ctx context.Context) {
	if r.Interval <= 0 || r.Status == nil {
		return
	}
	ticker := time.NewTicker(r.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.Once(ctx)
		}
	}
}
