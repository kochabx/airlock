package admin

import (
	"errors"
	"log/slog"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/kochabx/airlock/internal/ingress/httpserver"
)

func bindStrictJSON[T any](c *gin.Context, invalidMsg string) (T, bool) {
	var body T
	if err := c.ShouldBindWith(&body, httpserver.StrictJSON{}); err != nil {
		httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, invalidMsg)
		return body, false
	}
	return body, true
}

type errorMapping struct {
	target error
	status int
	code   string
}

func mapDomainError(
	c *gin.Context,
	logger *slog.Logger,
	err error,
	logMsg, fallbackMsg string,
	mappings ...errorMapping,
) {
	for _, m := range mappings {
		if errors.Is(err, m.target) {
			httpserver.Problem(c, m.status, m.code, err.Error())
			return
		}
	}
	logger.Error(logMsg, "error", err)
	httpserver.Problem(c, http.StatusInternalServerError, httpserver.CodeUnavailable, fallbackMsg)
}
