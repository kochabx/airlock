package app

import (
	"context"

	"github.com/kochabx/airlock/internal/broker"
)

// AuthorizeRead decides whether call may read again under the live
// catalog, policy and access windows. Only read bindings pass.
func (gw *Gateway) AuthorizeRead(ctx context.Context, call *broker.Call) error {
	_, err := gw.authorize.Execute(broker.WithReadOnlyExecution(ctx), call)
	return err
}
