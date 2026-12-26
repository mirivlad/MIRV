// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/xuri/excelize/v2"
	"io"
	"net/http"
	"strings"
	"unicode/utf8"
)

var portableAssetFields = []string{"name", "kind", "inventory_number", "serial_number", "manufacturer", "component_type", "allocation", "condition", "accounting", "obsolescence", "supplier", "purchased_on", "warranty_until", "software_version", "license_type", "license_seats", "license_until", "notes"}

const maxExchangeRows = 1000
const maxExchangeBytes = 6 << 20

func assetRows(data []byte, format string) ([]map[string]*string, error) {
	var table [][]string
	if format == "csv" {
		data = bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})
		if !utf8.Valid(data) {
			return nil, errors.New("encoding")
		}
		r := csv.NewReader(bytes.NewReader(data))
		r.FieldsPerRecord = -1
		if first, _, _ := bytes.Cut(data, []byte("\n")); bytes.Count(first, []byte(";")) > bytes.Count(first, []byte(",")) {
			r.Comma = ';'
		}
		for {
			row, e := r.Read()
			if e == io.EOF {
				break
			}
			if e != nil {
				return nil, e
			}
			table = append(table, row)
			if len(table) > maxExchangeRows+1 {
				return nil, errors.New("rows")
			}
		}
	} else if format == "xlsx" {
		book, e := excelize.OpenReader(bytes.NewReader(data), excelize.Options{UnzipSizeLimit: 32 << 20, UnzipXMLSizeLimit: 8 << 20})
		if e != nil {
			return nil, e
		}
		defer book.Close()
		sheets := book.GetSheetList()
		if len(sheets) != 1 {
			return nil, errors.New("single worksheet required")
		}
		rows, e := book.Rows(sheets[0])
		if e != nil {
			return nil, e
		}
		defer rows.Close()
		for rows.Next() {
			row, e := rows.Columns()
			if e != nil {
				return nil, e
			}
			if len(table) > maxExchangeRows || len(row) > len(portableAssetFields) {
				return nil, errors.New("rows or columns")
			}
			for i := range row {
				cell, _ := excelize.CoordinatesToCellName(i+1, len(table)+1)
				formula, e := book.GetCellFormula(sheets[0], cell)
				if e != nil || formula != "" {
					return nil, errors.New("formulas not supported")
				}
			}
			table = append(table, row)
		}
		if e = rows.Error(); e != nil {
			return nil, e
		}
	} else {
		return nil, errors.New("format")
	}
	if len(table) < 2 {
		return nil, errors.New("no rows")
	}
	header := table[0]
	allowed := map[string]bool{}
	for _, k := range portableAssetFields {
		allowed[k] = true
	}
	seen := map[string]bool{}
	for i, k := range header {
		k = strings.TrimSpace(k)
		if !allowed[k] || seen[k] {
			return nil, errors.New("header")
		}
		seen[k] = true
		header[i] = k
	}
	if !seen["name"] || !seen["kind"] {
		return nil, errors.New("name and kind required")
	}
	result := make([]map[string]*string, 0, len(table)-1)
	for _, row := range table[1:] {
		if len(row) > len(header) {
			return nil, errors.New("columns")
		}
		fields := map[string]*string{}
		nonempty := false
		for i, key := range header {
			v := ""
			if i < len(row) {
				v = row[i]
			}
			if !utf8.ValidString(v) || strings.ContainsRune(v, 0) || len([]rune(v)) > 4000 {
				return nil, errors.New("cell")
			}
			if v != "" {
				nonempty = true
				value := v
				fields[key] = &value
			} else if key == "name" || key == "kind" {
				value := ""
				fields[key] = &value
			}
		}
		if nonempty {
			result = append(result, fields)
		}
	}
	if len(result) < 1 {
		return nil, errors.New("no rows")
	}
	return result, nil
}

func (s *identity) importCards(w http.ResponseWriter, r *http.Request) {
	if !s.mutation(w, r) {
		return
	}
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	var in struct {
		Org     string `json:"org_id"`
		Key     string `json:"request_key"`
		Format  string `json:"format"`
		Data    []byte `json:"data"`
		Preview bool   `json:"preview"`
	}
	if decodeJSONLimit(w, r, &in, 8<<20) != nil || !orgIDPattern.MatchString(in.Org) || !keyPattern.MatchString(in.Key) || len(in.Data) > maxExchangeBytes {
		failure(w, 400, "invalid_input")
		return
	}
	rows, e := assetRows(in.Data, in.Format)
	if e != nil {
		failure(w, 400, "invalid_import_file")
		return
	}
	payload, e := json.Marshal(rows)
	if e != nil {
		failure(w, 400, "invalid_input")
		return
	}
	tx, e := s.pool.Begin(r.Context())
	if e != nil {
		kbError(w, e)
		return
	}
	defer tx.Rollback(r.Context())
	var out json.RawMessage
	e = tx.QueryRow(r.Context(), "SELECT mirv_inv.import_cards($1,$2::uuid,$3,$4::jsonb)", digest, in.Org, in.Key, payload).Scan(&out)
	if e != nil {
		var pe *pgconn.PgError
		if errors.As(e, &pe) && strings.HasPrefix(pe.Detail, "row:") {
			jsonResponse(w, 400, map[string]any{"error": "invalid_import_row", "row": strings.TrimPrefix(pe.Detail, "row:")})
			return
		}
		kbError(w, e)
		return
	}
	if !in.Preview {
		if e = tx.Commit(r.Context()); e != nil {
			kbError(w, e)
			return
		}
	}
	jsonResponse(w, 200, out)
}
func rawCell(v json.RawMessage) string {
	if len(v) == 0 || string(v) == "null" {
		return ""
	}
	var s string
	if json.Unmarshal(v, &s) == nil {
		return s
	}
	return string(v)
}
func safeCSV(s string) string {
	t := strings.TrimLeft(s, " \t\r\n")
	if len(t) > 0 && strings.ContainsRune("=+-@", rune(t[0])) || strings.HasPrefix(s, "\t") || strings.HasPrefix(s, "\r") {
		return "'" + s
	}
	return s
}
func exportAssetSheet(rows [][]string, format string) ([]byte, string, error) {
	var b bytes.Buffer
	if format == "csv" {
		b.Write([]byte{0xef, 0xbb, 0xbf})
		w := csv.NewWriter(&b)
		for _, row := range rows {
			safe := make([]string, len(row))
			for i, v := range row {
				safe[i] = safeCSV(v)
			}
			if e := w.Write(safe); e != nil {
				return nil, "", e
			}
		}
		w.Flush()
		return b.Bytes(), "text/csv; charset=utf-8", w.Error()
	}
	f := excelize.NewFile()
	defer f.Close()
	for i, row := range rows {
		for j, v := range row {
			cell, _ := excelize.CoordinatesToCellName(j+1, i+1)
			if e := f.SetCellStr("Sheet1", cell, v); e != nil {
				return nil, "", e
			}
		}
	}
	if e := f.Write(&b); e != nil {
		return nil, "", e
	}
	return b.Bytes(), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", nil
}
func (s *identity) exportCards(w http.ResponseWriter, r *http.Request) {
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	org, format := r.URL.Query().Get("org"), r.URL.Query().Get("format")
	if !orgIDPattern.MatchString(org) || (format != "csv" && format != "xlsx") {
		failure(w, 400, "invalid_input")
		return
	}
	tx, e := s.pool.BeginTx(r.Context(), pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if e != nil {
		kbError(w, e)
		return
	}
	defer tx.Rollback(r.Context())
	rows := [][]string{portableAssetFields}
	for offset := 0; offset <= 100000; offset += 100 {
		var out json.RawMessage
		if e = tx.QueryRow(r.Context(), "SELECT mirv_inv.read($1,$2::uuid,false,false,false,'','','',$3)", digest, org, offset).Scan(&out); e != nil {
			kbError(w, e)
			return
		}
		var page []map[string]json.RawMessage
		if e = json.Unmarshal(out, &page); e != nil {
			kbError(w, e)
			return
		}
		for _, a := range page {
			if rawCell(a["disposition"]) != "retained" || rawCell(a["parent_id"]) != "" {
				continue
			}
			row := make([]string, len(portableAssetFields))
			for i, k := range portableAssetFields {
				row[i] = rawCell(a[k])
			}
			rows = append(rows, row)
			if len(rows) > maxExchangeRows+1 {
				failure(w, 400, "export_limit")
				return
			}
		}
		if len(page) < 100 {
			break
		}
		if offset == 100000 {
			failure(w, 400, "export_limit")
			return
		}
	}
	data, mime, e := exportAssetSheet(rows, format)
	if e != nil {
		kbError(w, e)
		return
	}
	w.Header().Set("Content-Type", mime)
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=mirv-assets.%s", format))
	w.Header().Set("Cache-Control", "no-store")
	w.Write(data)
}
