// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

var version = "development"
var commit = "unknown"
var builtAt = "unknown"

type buildInfo struct {
	Version    string `json:"version"`
	Commit     string `json:"commit"`
	BuiltAt    string `json:"built_at"`
	Repository string `json:"repository"`
}

func metadata() buildInfo {
	return buildInfo{version, commit, builtAt, "https://github.com/mirivlad/MIRV"}
}

func jsonResponse(w http.ResponseWriter, code int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(value)
}

func handler(ping func(context.Context) error, identities ...*identity) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if ping(ctx) != nil {
			jsonResponse(w, http.StatusServiceUnavailable, map[string]string{"status": "unavailable"})
			return
		}
		jsonResponse(w, http.StatusOK, map[string]string{"status": "ready"})
	})
	mux.HandleFunc("GET /api/v1/build", func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, http.StatusOK, metadata())
	})
	registerWeb(mux)
	for _, identity := range identities {
		identity.register(mux)
	}
	return mux
}

func requiredEnv(key string) (string, error) {
	v := os.Getenv(key)
	if v == "" {
		return "", fmt.Errorf("%s is required", key)
	}
	return v, nil
}

func dbConfig() (*pgxpool.Config, error) {
	// Do not interpolate credentials into a DSN or print the resulting config.
	host, err := requiredEnv("MIRV_DB_HOST")
	if err != nil {
		return nil, err
	}
	user, err := requiredEnv("MIRV_DB_USER")
	if err != nil {
		return nil, err
	}
	password, err := requiredEnv("MIRV_DB_PASSWORD")
	if err != nil {
		return nil, err
	}
	name, err := requiredEnv("MIRV_DB_NAME")
	if err != nil {
		return nil, err
	}
	sslMode := os.Getenv("MIRV_DB_SSLMODE")
	if sslMode == "" {
		sslMode = "require"
	}
	switch sslMode {
	case "disable", "require", "verify-ca", "verify-full":
	default:
		return nil, errors.New("invalid MIRV_DB_SSLMODE")
	}
	return makeDBConfig(host, user, password, name, sslMode)
}

func envDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func run() error {
	port := envDefault("MIRV_HTTP_PORT", "8080")
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return errors.New("invalid MIRV_HTTP_PORT")
	}
	cfg, err := dbConfig()
	if err != nil {
		return err
	}
	if cfg.ConnConfig.User != runtimeRole {
		return errors.New("application requires restricted runtime database role")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return errors.New("could not initialize database pool")
	}
	defer pool.Close()
	identity, err := newIdentity(pool, envDefault("MIRV_PUBLIC_ORIGIN", "http://localhost:8080"))
	if err != nil {
		return err
	}
	identity.trustedProxies, err = parseTrustedProxies(os.Getenv("MIRV_TRUSTED_PROXIES"))
	if err != nil {
		return errors.New("invalid MIRV_TRUSTED_PROXIES")
	}
	if err = identity.syncEmbeddedArtifacts(ctx); err != nil {
		return errors.New("could not synchronize embedded agent artifacts")
	}
	workerCtx, cancelWorker := context.WithCancel(ctx)
	var workerWG sync.WaitGroup
	workerWG.Add(1)
	go func() {
		defer workerWG.Done()
		runAgentWorker(workerCtx, pool)
	}()
	defer func() {
		cancelWorker()
		workerWG.Wait()
	}()
	identity.vaultConfig = vaultConfig{dir: os.Getenv("MIRV_VAULT_MANAGED_DIR"), id: os.Getenv("MIRV_VAULT_ROOT_ID"), path: os.Getenv("MIRV_VAULT_ROOT_FILE")}
	defer func() { identity.vaultMu.Lock(); defer identity.vaultMu.Unlock(); identity.setVaultRoot(nil) }()
	srv := &http.Server{Addr: ":" + port, Handler: handler(func(ctx context.Context) error { return ready(ctx, pool) }, identity), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 1 << 20}
	finished := make(chan error, 1)
	go func() { finished <- srv.ListenAndServe() }()
	log.Printf("MIRV %s listening on port %s", version, port)
	select {
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return srv.Shutdown(shutdown)
	case err := <-finished:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

func healthcheck() error {
	client := http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://127.0.0.1:" + envDefault("MIRV_HTTP_PORT", "8080") + "/readyz")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errors.New("not ready")
	}
	return nil
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "vault-keygen" {
		r, e := createManagedRoot(os.Getenv("MIRV_VAULT_ROTATE_NEW_DIR"))
		if e != nil {
			log.Fatal("could not create new private root file; never overwrite existing keys")
		}
		clear(r.key[:])
		log.Print("new root saved in separate protected directory")
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "vault-rotate" {
		if e := rotateVault(); e != nil {
			log.Fatal(e)
		}
		log.Print("root rewrap committed; install the new key before restarting the app; retain the old backup")
		return
	}

	if len(os.Args) == 2 && os.Args[1] == "healthcheck" {
		if err := healthcheck(); err != nil {
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "migrate" {
		if err := migrate(); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "bootstrap" {
		if err := bootstrap(); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) != 1 {
		log.Fatal("unsupported command")
	}
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
