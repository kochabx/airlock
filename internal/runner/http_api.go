package runner

import "github.com/kochabx/airlock/internal/broker/controlplane"

const (
	healthPath       = "/healthz"
	capabilitiesPath = "/v1/capabilities"
	resolveImagePath = "/v1/resolve-image"
	reconcilePath    = "/v1/reconcile"
	statusPath       = "/v1/status"
	logsPath         = "/v1/logs/"
	logsSinceSeq     = "sinceSeq"
)

type resolveImageRequest struct {
	Image string `json:"image"`
}

type reconcileRequest struct {
	Revision  int64                         `json:"revision"`
	Workloads []controlplane.RunnerWorkload `json:"workloads"`
}
