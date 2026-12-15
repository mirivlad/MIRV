// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"embed"
	"io/fs"
	"net/http"
	"strings"
)

//go:embed all:webdist
var webFiles embed.FS

func registerWeb(mux *http.ServeMux) {
	assets, err := fs.Sub(webFiles, "webdist")
	if err != nil {
		panic("embedded web assets missing")
	}
	files := http.FileServer(http.FS(assets))
	serve := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' blob:; connect-src 'self'; font-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
		if strings.HasPrefix(r.URL.Path, "/assets/") {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "no-cache")
		}
		name := strings.TrimPrefix(r.URL.Path, "/")
		if name == "" {
			name = "index.html"
		}
		if _, err := fs.Stat(assets, name); err != nil {
			if r.URL.Path == "/" {
				http.Error(w, "Web build not embedded", http.StatusServiceUnavailable)
				return
			}
			http.NotFound(w, r)
			return
		}
		files.ServeHTTP(w, r)
	}
	mux.HandleFunc("GET /{$}", serve)
	mux.HandleFunc("GET /assets/", serve)
	mux.HandleFunc("GET /mark.svg", serve)
}
