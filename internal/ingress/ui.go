package ingress

import (
	"embed"
	"io/fs"
	"mime"
	"net/http"
	"net/url"
	"path"
	"strings"

	"github.com/gin-gonic/gin"
)

// The optional management console (`airlock serve --ui`). It is static
// HTML/CSS/JS embedded in the binary: no build step, no external assets.
// Every action goes through the authenticated review and admin APIs, with
// either a token the operator types in (kept in sessionStorage) or an SSO
// session (encrypted HttpOnly cookie, see ui_auth.go) that is checked by
// the same authenticators, so the console adds no authority of its own and
// never writes configuration.

//go:embed ui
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

// mountUI registers /ui; it is only called when the console is enabled.
// /ui/auth/* is the SSO login flow when auth is configured, else 404.
func mountUI(engine *gin.Engine, protect *http.CrossOriginProtection, auth *UIAuth) {
	static, _ := fs.Sub(uiFiles, "ui")
	serve := func(c *gin.Context) {
		name := strings.TrimPrefix(path.Clean("/"+c.Param("file")), "/")
		if auth.serveAuth(c, name) {
			return
		}
		if c.Request.Method == http.MethodPost {
			problem(c, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
			return
		}
		if name == "" {
			name = "index.html"
		}
		data, err := fs.ReadFile(static, name)
		if err != nil {
			problem(c, http.StatusNotFound, "not_found", "not found")
			return
		}
		contentType := mime.TypeByExtension(path.Ext(name))
		if contentType == "" {
			contentType = "application/octet-stream"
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
