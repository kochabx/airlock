package ingress

import (
	"embed"
	"io/fs"
	"mime"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"

	"github.com/gin-gonic/gin"
)

// The optional management console (`airlock serve --ui`): a React app
// built from web/ by `make ui-build` into ui/dist and embedded in the
// binary. Every action goes through the authenticated review and admin
// APIs with the console session (an encrypted HttpOnly cookie, see
// ui_auth.go) checked by the same authenticators, so the console adds no
// authority of its own and never writes configuration.

//go:embed all:ui/dist
var uiFiles embed.FS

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

// consoleAssets is the built console, or nil when ui/dist holds only its
// placeholder (a checkout built without `make ui-build`).
var consoleAssets = sync.OnceValue(func() fs.FS {
	static, err := fs.Sub(uiFiles, "ui/dist")
	if err != nil {
		return nil
	}
	if _, err := fs.Stat(static, "index.html"); err != nil {
		return nil
	}
	return static
})

// mountUI registers /ui; it is only called when the console is enabled.
// /ui/auth/* is the SSO login flow when auth is configured, else 404.
func mountUI(engine *gin.Engine, protect *http.CrossOriginProtection, auth *UIAuth) {
	// The sign-in routes are resolved once here, not per request.
	authRoutes := auth.routes()
	serve := func(c *gin.Context) {
		name := strings.TrimPrefix(path.Clean("/"+c.Param("file")), "/")
		if authRoutes.serve(c, name) {
			return
		}
		if c.Request.Method == http.MethodPost {
			problem(c, http.StatusMethodNotAllowed, codeMethodNotAllowed, "method not allowed")
			return
		}
		static := consoleAssets()
		if static == nil {
			problem(c, http.StatusServiceUnavailable, "console_not_built",
				"the console assets were not built into this binary; run make ui-build and rebuild")
			return
		}
		if name == "" {
			name = "index.html"
		}
		data, err := fs.ReadFile(static, name)
		if err != nil || strings.HasPrefix(path.Base(name), ".") {
			problem(c, http.StatusNotFound, codeNotFound, "not found")
			return
		}
		contentType := mime.TypeByExtension(path.Ext(name))
		if contentType == "" {
			contentType = "application/octet-stream"
		}
		// Bundles under assets/ are content-hashed, so they never change.
		if strings.HasPrefix(name, "assets/") {
			c.Header("Cache-Control", "public, max-age=31536000, immutable")
		}
		c.Data(http.StatusOK, contentType, data)
	}
	ui := engine.Group("/ui", uiHeaders, crossOrigin(protect))
	ui.GET("", func(c *gin.Context) {
		// Keep the query so /ui?plan=<id> deep links survive the redirect;
		// the path is fixed, so this cannot redirect off the console.
		c.Redirect(http.StatusMovedPermanently, (&url.URL{Path: "/ui/", RawQuery: c.Request.URL.RawQuery}).String())
	})
	ui.GET("/*file", serve)
	ui.HEAD("/*file", serve)
	ui.POST("/*file", limitBody(maxSmallJSONBody), serve)
}
