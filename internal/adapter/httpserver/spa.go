package httpserver

import (
	"io/fs"
	"net/http"
	"path"
	"strings"

	"github.com/go-chi/chi/v5"
)

// mountSPA attaches embedded static SPA asset serving and client-side routing fallback
// when spaFS contains a built index.html. Routes under /api/* remain strict 404 on miss.
func mountSPA(r chi.Router, spaFS fs.FS) bool {
	if spaFS == nil {
		return false
	}
	indexBytes, err := fs.ReadFile(spaFS, "index.html")
	if err != nil || len(indexBytes) == 0 {
		return false
	}

	fileServer := http.FileServer(http.FS(spaFS))

	r.Get("/*", func(w http.ResponseWriter, req *http.Request) {
		reqPath := req.URL.Path
		if reqPath == "/api" || strings.HasPrefix(reqPath, "/api/") {
			http.NotFound(w, req)
			return
		}

		clean := strings.TrimPrefix(path.Clean(reqPath), "/")
		if clean != "" && clean != "." {
			if info, err := fs.Stat(spaFS, clean); err == nil && !info.IsDir() {
				if strings.HasPrefix(clean, "assets/") {
					w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
				}
				fileServer.ServeHTTP(w, req)
				return
			}
		}

		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(indexBytes)
	})

	return true
}
