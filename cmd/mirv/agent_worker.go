// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"context"
	"encoding/json"
	"log"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func agentWorkerTick(ctx context.Context, pool *pgxpool.Pool, query string) {
	tickCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var out json.RawMessage
	if err := pool.QueryRow(tickCtx, query).Scan(&out); err != nil {
		if ctx.Err() == nil {
			log.Printf("agent worker tick failed: %v", err)
		}
	}
}

func runAgentWorker(ctx context.Context, pool *pgxpool.Pool) {
	scheduler := time.NewTicker(30 * time.Second)
	retention := time.NewTicker(time.Hour)
	defer scheduler.Stop()
	defer retention.Stop()
	agentWorkerTick(ctx, pool, "SELECT to_jsonb(mirv_agent.scheduler_tick())")
	for {
		select {
		case <-ctx.Done():
			return
		case <-scheduler.C:
			agentWorkerTick(ctx, pool, "SELECT to_jsonb(mirv_agent.scheduler_tick())")
		case <-retention.C:
			agentWorkerTick(ctx, pool, "SELECT mirv_agent.retention_cleanup()")
			agentWorkerTick(ctx, pool, "SELECT mirv_agent.enroll_cleanup()")
		}
	}
}
