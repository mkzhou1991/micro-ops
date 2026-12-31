package web

import (
	"embed"
	"io/fs"
	"net/http"
	"path"
	"strings"
)

// Dist contains the production Vite build. It is embedded into the control
// plane binary so a single binary can serve the complete product.
//
//go:embed all:dist
var Dist embed.FS

// Handler serves static assets and falls back to index.html for client-side
// routes. Unknown API paths are never rewritten to the SPA shell.
func Handler() http.Handler {
	sub, err := fs.Sub(Dist, "dist")
	if err != nil {
		return http.NotFoundHandler()
	}
	files := http.FileServer(http.FS(sub))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			http.NotFound(w, r)
			return
		}
		name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
		if name != "" && name != "." {
			if f, err := sub.Open(name); err == nil {
				st, statErr := f.Stat()
				_ = f.Close()
				if statErr == nil && !st.IsDir() {
					if strings.HasPrefix(name, "assets/") {
						w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
					}
					files.ServeHTTP(w, r)
					return
				}
			}
			// Asset-looking URLs should 404 rather than return HTML.
			if path.Ext(name) != "" {
				http.NotFound(w, r)
				return
			}
		}
		raw, err := fs.ReadFile(sub, "index.html")
		if err != nil {
			http.Error(w, "web assets are not built", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		_, _ = w.Write(raw)
	})
}
