package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHealthAndReadiness(t *testing.T) {
	for _, c := range []struct {
		path string
		ping error
		code int
		body string
	}{
		{"/healthz", errors.New("db offline"), 200, "ok"},
		{"/readyz", nil, 200, "ready"},
		{"/readyz", errors.New("password=do-not-expose"), 503, "unavailable"},
		{"/api/v1/build", nil, 200, "github.com/mirivlad/MIRV"},
		{"/missing", nil, 404, "404"},
	} {
		t.Run(c.path+c.body, func(t *testing.T) {
			w := httptest.NewRecorder()
			handler(func(context.Context) error { return c.ping }).ServeHTTP(w, httptest.NewRequest(http.MethodGet, c.path, nil))
			if w.Code != c.code || !strings.Contains(w.Body.String(), c.body) || strings.Contains(w.Body.String(), "do-not-expose") {
				t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
			}
		})
	}
}
func TestDatabaseConfiguration(t *testing.T) {
	t.Setenv("MIRV_DB_HOST", "db")
	t.Setenv("MIRV_DB_NAME", "mirv")
	t.Setenv("MIRV_DB_USER", "mirv")
	t.Setenv("MIRV_DB_PASSWORD", "p@ss:/?#word")
	t.Setenv("MIRV_DB_SSLMODE", "disable")
	cfg, err := dbConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ConnConfig.Password != "p@ss:/?#word" || cfg.ConnConfig.Host != "db" {
		t.Fatal("credentials or host incorrectly parsed")
	}
	t.Setenv("MIRV_DB_PASSWORD", "")
	if _, err := dbConfig(); err == nil {
		t.Fatal("empty password accepted")
	}
}
