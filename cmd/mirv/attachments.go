// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"encoding/json"
	"errors"
	"github.com/jackc/pgx/v5"
	"io"
	"mime"
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"
)

const attachmentLimit = 10 << 20

func attachmentName(v string) bool {
	return utf8.ValidString(v) && len([]rune(v)) > 0 && len([]rune(v)) <= 255 && v != "." && v != ".." && !strings.ContainsAny(v, "/\\") && strings.IndexFunc(v, unicode.IsControl) < 0
}
func attachmentMIME(data []byte) string {
	switch m := http.DetectContentType(data); m {
	case "image/png", "image/jpeg", "image/gif", "image/webp":
		return m
	default:
		return "application/octet-stream"
	}
}
func (s *identity) kbUpload(w http.ResponseWriter, r *http.Request) {
	if !s.mutation(w, r) {
		return
	}
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	doc := r.URL.Query().Get("id")
	name := r.URL.Query().Get("name")
	key := r.Header.Get("X-MIRV-Request-Key")
	if !orgIDPattern.MatchString(doc) || !attachmentName(name) || !keyPattern.MatchString(key) {
		failure(w, 400, "invalid_input")
		return
	}
	if r.Header.Get("Content-Type") != "application/octet-stream" {
		failure(w, 400, "invalid_input")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, attachmentLimit)
	data, err := io.ReadAll(r.Body)
	if err != nil || len(data) == 0 {
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	err = s.pool.QueryRow(r.Context(), "SELECT mirv_kb.attachment_upload($1,$2::uuid,$3,$4,$5,$6)", digest, doc, name, attachmentMIME(data), data, key).Scan(&out)
	if err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}
func (s *identity) kbAttachments(w http.ResponseWriter, r *http.Request) {
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	doc := r.URL.Query().Get("id")
	if !orgIDPattern.MatchString(doc) {
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	err := s.pool.QueryRow(r.Context(), "SELECT mirv_kb.attachment_list($1,$2::uuid)", digest, doc).Scan(&out)
	if err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}
func (s *identity) kbAttachmentDelete(w http.ResponseWriter, r *http.Request) {
	if !s.mutation(w, r) {
		return
	}
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	var in struct {
		DocumentID string   `json:"document_id"`
		IDs        []string `json:"ids"`
		RequestKey string   `json:"request_key"`
	}
	if decodeJSONLimit(w, r, &in, 65536) != nil || !orgIDPattern.MatchString(in.DocumentID) || len(in.IDs) < 1 || len(in.IDs) > 100 || !keyPattern.MatchString(in.RequestKey) {
		failure(w, 400, "invalid_input")
		return
	}
	for _, id := range in.IDs {
		if !orgIDPattern.MatchString(id) {
			failure(w, 400, "invalid_input")
			return
		}
	}
	var out json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_kb.attachment_delete($1,$2::uuid,$3::uuid[],$4)", digest, in.DocumentID, in.IDs, in.RequestKey).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}
func (s *identity) kbAttachment(w http.ResponseWriter, r *http.Request) {
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if !orgIDPattern.MatchString(id) {
		failure(w, 404, "not_found")
		return
	}
	var name, kind string
	var data []byte
	err := s.pool.QueryRow(r.Context(), "SELECT filename,mime,content FROM mirv_kb.attachment_get($1,$2::uuid)", digest, id).Scan(&name, &kind, &data)
	if errors.Is(err, pgx.ErrNoRows) {
		failure(w, 404, "not_found")
		return
	}
	if err != nil {
		kbError(w, err)
		return
	}
	disposition := "attachment"
	if r.URL.Query().Get("inline") == "1" && kind == attachmentMIME(data) && strings.HasPrefix(kind, "image/") {
		disposition = "inline"
	} else {
		kind = "application/octet-stream"
	}
	w.Header().Set("Content-Type", kind)
	w.Header().Set("Content-Disposition", mime.FormatMediaType(disposition, map[string]string{"filename": name}))
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	w.WriteHeader(200)
	_, _ = w.Write(data)
}
