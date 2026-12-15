// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"unicode/utf8"
)

const bundleLimit = 54 << 20

var bundleSlots = make(chan struct{}, 1)

type bundleFile struct {
	ID       string `json:"id"`
	Filename string `json:"filename"`
	MIME     string `json:"mime,omitempty"`
	Data     []byte `json:"data,omitempty"`
}
type bundleManifest struct {
	Format      string       `json:"format"`
	Title       string       `json:"title"`
	Attachments []bundleFile `json:"attachments"`
}
type bundleDocument struct {
	Title       string       `json:"title"`
	Body        string       `json:"body"`
	Attachments []bundleFile `json:"attachments"`
}

func makeBundle(d bundleDocument) ([]byte, error) {
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	write := func(name string, data []byte) error {
		w, e := z.Create(name)
		if e != nil {
			return e
		}
		_, e = w.Write(data)
		return e
	}
	manifest := bundleManifest{Format: "mirv-runbook-1", Title: d.Title, Attachments: []bundleFile{}}
	for _, a := range d.Attachments {
		if !orgIDPattern.MatchString(a.ID) || !attachmentName(a.Filename) {
			return nil, errors.New("invalid attachment")
		}
		if err := write("attachments/"+a.ID, a.Data); err != nil {
			return nil, err
		}
		d.Body = strings.ReplaceAll(d.Body, "/api/v1/runbooks/attachment/"+a.ID, "attachments/"+a.ID)
		manifest.Attachments = append(manifest.Attachments, bundleFile{ID: a.ID, Filename: a.Filename})
	}
	m, e := json.MarshalIndent(manifest, "", "  ")
	if e != nil {
		return nil, e
	}
	if e = write("manifest.json", m); e != nil {
		return nil, e
	}
	if e = write("document.md", []byte(d.Body)); e != nil {
		return nil, e
	}
	if e = z.Close(); e != nil {
		return nil, e
	}
	return buf.Bytes(), nil
}
func parseBundle(raw []byte) (bundleDocument, error) {
	bad := errors.New("invalid bundle")
	var result bundleDocument
	if len(raw) > bundleLimit {
		return result, bad
	}
	z, e := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if e != nil || len(z.File) > 102 {
		return result, bad
	}
	files := map[string]*zip.File{}
	for _, f := range z.File {
		if f.FileInfo().IsDir() || !f.Mode().IsRegular() || files[f.Name] != nil {
			return result, bad
		}
		if f.Name != "manifest.json" && f.Name != "document.md" && (!strings.HasPrefix(f.Name, "attachments/") || !orgIDPattern.MatchString(strings.TrimPrefix(f.Name, "attachments/"))) {
			return result, bad
		}
		files[f.Name] = f
	}
	read := func(name string, max uint64) ([]byte, error) {
		f := files[name]
		if f == nil || f.UncompressedSize64 > max {
			return nil, bad
		}
		r, e := f.Open()
		if e != nil {
			return nil, e
		}
		defer r.Close()
		v, e := io.ReadAll(io.LimitReader(r, int64(max)+1))
		if e != nil || uint64(len(v)) > max || uint64(len(v)) != f.UncompressedSize64 {
			return nil, bad
		}
		return v, nil
	}
	rawManifest, e := read("manifest.json", 128<<10)
	if e != nil {
		return result, bad
	}
	var m bundleManifest
	dec := json.NewDecoder(bytes.NewReader(rawManifest))
	dec.DisallowUnknownFields()
	if dec.Decode(&m) != nil || dec.Decode(new(any)) != io.EOF || m.Format != "mirv-runbook-1" || !utf8.Valid(rawManifest) || len(m.Attachments) > 100 || len(files) != len(m.Attachments)+2 {
		return result, bad
	}
	m.Title = strings.TrimSpace(m.Title)
	if m.Title == "" || len([]rune(m.Title)) > 255 || strings.ContainsRune(m.Title, 0) {
		return result, bad
	}
	body, e := read("document.md", 1<<20)
	if e != nil || !utf8.Valid(body) || bytes.ContainsRune(body, 0) {
		return result, bad
	}
	result = bundleDocument{Title: m.Title, Body: string(body), Attachments: []bundleFile{}}
	ids := map[string]bool{}
	total := 0
	for _, a := range m.Attachments {
		if !orgIDPattern.MatchString(a.ID) || ids[a.ID] || !attachmentName(a.Filename) || a.Data != nil || a.MIME != "" {
			return result, bad
		}
		ids[a.ID] = true
		a.Data, e = read("attachments/"+a.ID, attachmentLimit)
		if e != nil || len(a.Data) == 0 {
			return result, bad
		}
		total += len(a.Data)
		if total > 50<<20 {
			return result, bad
		}
		a.MIME = attachmentMIME(a.Data)
		result.Attachments = append(result.Attachments, a)
	}
	return result, nil
}
func (s *identity) kbBundleExport(w http.ResponseWriter, r *http.Request) {
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	id := r.URL.Query().Get("id")
	if !orgIDPattern.MatchString(id) {
		failure(w, 400, "invalid_input")
		return
	}
	select {
	case bundleSlots <- struct{}{}:
		defer func() { <-bundleSlots }()
	default:
		failure(w, 429, "try_later")
		return
	}
	var raw []byte
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_kb.bundle_export($1,$2::uuid)", digest, id).Scan(&raw); err != nil {
		kbError(w, err)
		return
	}
	var d bundleDocument
	if json.Unmarshal(raw, &d) != nil {
		failure(w, 503, "unavailable")
		return
	}
	out, err := makeBundle(d)
	if err != nil {
		failure(w, 503, "unavailable")
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", "attachment; filename=runbook-"+id+".zip")
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(out)
}
func (s *identity) kbBundleImport(w http.ResponseWriter, r *http.Request) {
	if !s.mutation(w, r) {
		return
	}
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	col := r.URL.Query().Get("collection")
	key := r.Header.Get("X-MIRV-Request-Key")
	if !orgIDPattern.MatchString(col) || !keyPattern.MatchString(key) || r.Header.Get("Content-Type") != "application/zip" {
		failure(w, 400, "invalid_input")
		return
	}
	select {
	case bundleSlots <- struct{}{}:
		defer func() { <-bundleSlots }()
	default:
		failure(w, 429, "try_later")
		return
	}
	raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, bundleLimit))
	if e != nil {
		failure(w, 400, "invalid_input")
		return
	}
	d, e := parseBundle(raw)
	if e != nil {
		failure(w, 400, "invalid_input")
		return
	}
	hash := sha256.Sum256(append([]byte("bundle:"+col+":"), raw...))
	files, e := json.Marshal(d.Attachments)
	if e != nil {
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	if e = s.pool.QueryRow(r.Context(), "SELECT mirv_kb.bundle_import($1,$2::uuid,$3,$4,$5::jsonb,$6,$7)", digest, col, d.Title, d.Body, files, key, hex.EncodeToString(hash[:])).Scan(&out); e != nil {
		kbError(w, e)
		return
	}
	jsonResponse(w, 200, out)
}
