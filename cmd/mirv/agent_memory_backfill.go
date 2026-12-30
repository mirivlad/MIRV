package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strconv"

	"github.com/jackc/pgx/v5"
)

const memoryBackfillPageSize = 20

type memoryBackfillRow struct {
	id      string
	facts   map[string]any
	payload []byte
}

func decodeStoredSnapshot(payload []byte) (map[string]any, bool) {
	if len(payload) == 0 {
		return nil, false
	}
	var reader io.Reader = bytes.NewReader(payload)
	if len(payload) >= 2 && payload[0] == 0x1f && payload[1] == 0x8b {
		zr, err := gzip.NewReader(bytes.NewReader(payload))
		if err != nil {
			return nil, false
		}
		defer zr.Close()
		reader = io.LimitReader(zr, agentSnapshotMaxBytes+1)
	}
	raw, err := io.ReadAll(reader)
	if err != nil || len(raw) == 0 || len(raw) > agentSnapshotMaxBytes {
		return nil, false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var data map[string]any
	if err := decoder.Decode(&data); err != nil {
		return nil, false
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return nil, false
	}
	return data, true
}

func extractStoredMemoryFacts(data map[string]any) map[string]any {
	sections, _ := data["sections"].(map[string]any)
	memory, _ := sections["memory"].(map[string]any)
	if memory == nil {
		return nil
	}
	facts := map[string]any{}
	if total, ok := memory["total_bytes"].(json.Number); ok {
		if value, err := strconv.ParseInt(total.String(), 10, 64); err == nil && value >= 0 && value <= 1<<62 {
			facts["memory_total_bytes"] = value
		} else if value, err := strconv.ParseFloat(total.String(), 64); err == nil && value >= 0 && value <= float64(1<<62) {
			facts["memory_total_bytes"] = int64(value)
		}
	}
	if modules, ok := memory["modules"].([]any); ok {
		facts["memory_modules"] = len(modules)
	}
	if len(facts) == 0 {
		return nil
	}
	return facts
}

func backfillStoredMemoryFacts(ctx context.Context, tx pgx.Tx) error {
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT to_regclass('mirv_agent.observations') IS NOT NULL
 AND to_regclass('mirv_agent.snapshots') IS NOT NULL`).Scan(&exists); err != nil || !exists {
		return err
	}
	lastID := "00000000-0000-0000-0000-000000000000"
	for {
		rows, err := tx.Query(ctx, `SELECT o.id::text,o.facts,s.payload
 FROM mirv_agent.observations o
 JOIN mirv_agent.snapshots s ON s.id=o.last_snapshot_id AND s.org_id=o.org_id
 WHERE o.entity_kind='system' AND o.id>$1::uuid
  AND (NOT (o.facts ? 'memory_total_bytes') OR NOT (o.facts ? 'memory_modules'))
 ORDER BY o.id LIMIT $2`, lastID, memoryBackfillPageSize)
		if err != nil {
			return err
		}
		page := make([]memoryBackfillRow, 0, memoryBackfillPageSize)
		for rows.Next() {
			var id string
			var factsRaw, payload []byte
			if err := rows.Scan(&id, &factsRaw, &payload); err != nil {
				rows.Close()
				return err
			}
			var facts map[string]any
			if err := json.Unmarshal(factsRaw, &facts); err != nil {
				facts = map[string]any{}
			}
			page = append(page, memoryBackfillRow{id: id, facts: facts, payload: payload})
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		if len(page) == 0 {
			return nil
		}
		lastID = page[len(page)-1].id
		for _, row := range page {
			data, ok := decodeStoredSnapshot(row.payload)
			if !ok {
				continue
			}
			recovered := extractStoredMemoryFacts(data)
			if len(recovered) == 0 {
				continue
			}
			added := map[string]any{}
			for key, value := range recovered {
				if _, present := row.facts[key]; !present {
					added[key] = value
				}
			}
			if len(added) == 0 {
				continue
			}
			encoded, err := json.Marshal(added)
			if err != nil {
				continue
			}
			if _, err := tx.Exec(ctx, `UPDATE mirv_agent.observations
 SET facts=facts || $2::jsonb,version=version+1,last_seen_at=clock_timestamp()
 WHERE id=$1::uuid
  AND EXISTS(SELECT 1 FROM jsonb_each($2::jsonb) e WHERE NOT (facts ? e.key))`,
				row.id, string(encoded)); err != nil {
				return err
			}
		}
	}
}
