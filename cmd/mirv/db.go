// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"errors"
	"github.com/jackc/pgx/v5/pgxpool"
	"net"
	"net/url"
	"strconv"
	"time"
)

func makeDBConfig(host, user, password, name, sslMode string) (*pgxpool.Config, error) {
	port := envDefault("MIRV_DB_PORT", "5432")
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return nil, errors.New("invalid MIRV_DB_PORT")
	}
	u := url.URL{Scheme: "postgresql", Host: net.JoinHostPort(host, port), Path: "/" + name, User: url.UserPassword(user, password)}
	q := url.Values{}
	q.Set("sslmode", sslMode)
	u.RawQuery = q.Encode()
	cfg, err := pgxpool.ParseConfig(u.String())
	if err != nil {
		return nil, errors.New("invalid database configuration")
	}
	cfg.MaxConns = 10
	cfg.MinConns = 0
	cfg.ConnConfig.ConnectTimeout = 3 * time.Second
	return cfg, nil
}
