package console

import (
	"io/fs"
	"mime"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"

	"github.com/gin-gonic/gin"
	"github.com/kochabx/airlock/internal/ingress/httpserver"
	"github.com/kochabx/airlock/internal/ingress/ui"
)

// uiCSP forbids inline script and style, third-party origins, framing and
// form posts; the page only talks to this gateway's own API.
const uiCSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; " +
	"base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

func uiHeaders(c *gin.Context) {
	h := c.Writer.Header()
	h.Set("Content-Security-Policy", uiCSP)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cache-Control", "no-store")
	c.Next()
}

// Assets returns the embedded console assets, or nil when not built.
func Assets() fs.FS { return consoleAssets() }

// consoleAssets is the built console, or nil when ui/dist holds only its
// placeholder (a checkout built without `make ui-build`).
var consoleAssets = sync.OnceValue(func() fs.FS {
	static, err := fs.Sub(ui.Dist, "dist")
	if err != nil {
		return nil
	}
	if _, err := fs.Stat(static, "index.html"); err != nil {
		return nil
	}
	return static
})

// Mount registers /ui; it is only called when the console is enabled.
// /ui/auth/* is the SSO login flow when auth is configured, else 404.
func Mount(engine *gin.Engine, rt *httpserver.Runtime, auth *UIAuth) {
	authRoutes := auth.routes()
	serve := func(c *gin.Context) {
		name := strings.TrimPrefix(path.Clean("/"+c.Param("file")), "/")
		if authRoutes.serve(c, name) {
			return
		}
		if c.Request.Method == http.MethodPost {
			httpserver.Problem(c, http.StatusMethodNotAllowed, httpserver.CodeMethodNotAllowed, "method not allowed")
			return
		}
		static := consoleAssets()
		if static == nil {
			httpserver.Problem(c, http.StatusServiceUnavailable, "console_not_built",
				"the console assets were not built into this binary; run make ui-build and rebuild")
			return
		}
		if name == "" {
			name = "index.html"
		}
		data, err := fs.ReadFile(static, name)
		if err != nil || strings.HasPrefix(path.Base(name), ".") {
			httpserver.Problem(c, http.StatusNotFound, httpserver.CodeNotFound, "not found")
			return
		}
		contentType := mime.TypeByExtension(path.Ext(name))
		if contentType == "" {
			contentType = "application/octet-stream"
		}
		if strings.HasPrefix(name, "assets/") {
			c.Header("Cache-Control", "public, max-age=31536000, immutable")
		}
		c.Data(http.StatusOK, contentType, data)
	}
	uiGroup := engine.Group("/ui", uiHeaders, httpserver.CrossOrigin(rt.Protect()))
	uiGroup.GET("", func(c *gin.Context) {
		c.Redirect(http.StatusMovedPermanently, (&url.URL{Path: "/ui/", RawQuery: c.Request.URL.RawQuery}).String())
	})
	uiGroup.GET("/*file", serve)
	uiGroup.HEAD("/*file", serve)
	uiGroup.POST("/*file", httpserver.LimitBody(httpserver.MaxSmallJSONBody), serve)
}
