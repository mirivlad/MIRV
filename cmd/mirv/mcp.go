// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type integrationContext struct{}
type integrationAccess struct {
	digest   []byte
	writable bool
}

func validIntegrationScope(mode string, ids []string) bool {
	if (mode != "all" && mode != "include" && mode != "exclude" && mode != "none") || len(ids) > 1000 || ((mode == "all" || mode == "none") && len(ids) != 0) || (mode == "include" && len(ids) == 0) {
		return false
	}
	for _, id := range ids {
		if !orgIDPattern.MatchString(id) {
			return false
		}
	}
	return true
}
func (s *identity) integrationCreate(w http.ResponseWriter, r *http.Request) {
	if !s.mutation(w, r) {
		return
	}
	_, session, ok := s.session(w, r)
	if !ok {
		return
	}
	var in struct {
		OrgID   string   `json:"org_id"`
		Mode    string   `json:"scope_mode"`
		OrgIDs  []string `json:"org_ids"`
		Outside bool     `json:"outside"`
		Label   string   `json:"label"`
		Write   *bool    `json:"can_write"`
		Days    *int64   `json:"days"`
	}
	if decodeJSONLimit(w, r, &in, 65536) != nil || in.Write == nil || in.Days == nil || *in.Days < 0 || len([]rune(strings.TrimSpace(in.Label))) < 1 || len([]rune(in.Label)) > 100 {
		failure(w, 400, "invalid_input")
		return
	}
	legacy, ok := optionalUUID(in.OrgID)
	if !ok {
		failure(w, 400, "invalid_input")
		return
	}
	if in.Mode == "" && legacy != nil && !in.Outside && len(in.OrgIDs) == 0 {
		in.Mode = "include"
		in.OrgIDs = []string{in.OrgID}
	} else if legacy != nil {
		failure(w, 400, "invalid_input")
		return
	}
	if in.OrgIDs == nil {
		in.OrgIDs = []string{}
	}
	if !validIntegrationScope(in.Mode, in.OrgIDs) {
		failure(w, 400, "invalid_input")
		return
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		failure(w, 503, "unavailable")
		return
	}
	encoded := base64.RawURLEncoding.EncodeToString(raw[:])
	digest, _ := tokenDigest(encoded)
	var out json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_auth.integration_create($1,$2,$3::uuid,$4,$5::uuid[],$6,$7,$8,$9)", session, digest, legacy, in.Mode, in.OrgIDs, in.Outside, strings.TrimSpace(in.Label), *in.Write, *in.Days).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, map[string]any{"credential": out, "token": "mirv_" + encoded})
}
func (s *identity) integrationList(w http.ResponseWriter, r *http.Request) {
	_, session, ok := s.session(w, r)
	if !ok {
		return
	}
	var out json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_auth.integration_list($1)", session).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}
func (s *identity) integrationRevoke(w http.ResponseWriter, r *http.Request) {
	if !s.mutation(w, r) {
		return
	}
	_, session, ok := s.session(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if !orgIDPattern.MatchString(id) {
		failure(w, 400, "invalid_input")
		return
	}
	if _, err := s.pool.Exec(r.Context(), "SELECT mirv_auth.integration_revoke($1,$2::uuid)", session, id); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, map[string]string{"status": "ok"})
}

type mcpPage struct {
	OrgID  string `json:"org_id,omitempty" jsonschema:"Optional organization UUID; omitted lists all authorized domains"`
	Offset int    `json:"offset,omitempty" jsonschema:"Pagination offset, page size 100"`
}
type mcpSearch struct {
	OrgID        string `json:"org_id,omitempty"`
	Q            string `json:"q,omitempty" jsonschema:"Search title and Markdown content"`
	CollectionID string `json:"collection_id,omitempty" jsonschema:"Optional collection UUID"`
	Offset       int    `json:"offset,omitempty"`
}
type mcpDocument struct {
	ID string `json:"id" jsonschema:"Document UUID"`
}
type mcpHistory struct {
	ID     string `json:"id"`
	Offset int    `json:"offset,omitempty"`
}
type mcpRevision struct {
	ID     string `json:"id"`
	Offset int    `json:"offset" jsonschema:"Exact revision number, not a page offset"`
}
type mcpCollectionCreate struct {
	OrgID     string `json:"org_id,omitempty" jsonschema:"Target organization; required for multi-organization grants unless scope_type is shared or restricted"`
	ScopeType string `json:"scope_type,omitempty" jsonschema:"organization, shared, or restricted"`
	Title     string `json:"title"`
	Key       string `json:"request_key" jsonschema:"Unique idempotency key; reuse only for identical operation"`
}
type mcpDocumentCreate struct {
	CollectionID string `json:"collection_id"`
	Title        string `json:"title"`
	Body         string `json:"body" jsonschema:"Markdown source"`
	Key          string `json:"request_key"`
}
type mcpDocumentUpdate struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Body     string `json:"body"`
	Revision int    `json:"revision" jsonschema:"Current revision obtained from get_document"`
	Key      string `json:"request_key"`
}

type mcpOrgList struct {
	Q      string `json:"q,omitempty"`
	Offset int    `json:"offset,omitempty"`
}
type mcpOrgCreate struct {
	Name string `json:"name"`
	Key  string `json:"request_key"`
}
type mcpOrgRename struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	ExpectedName string `json:"expected_name" jsonschema:"Current organization name obtained from list_organizations"`
	Key          string `json:"request_key"`
}
type mcpDirectoryList struct {
	OrgID  string `json:"org_id,omitempty"`
	Kind   string `json:"kind" jsonschema:"staff, department, or location"`
	Q      string `json:"q,omitempty"`
	Offset int    `json:"offset,omitempty"`
}
type mcpDirectoryCreate struct {
	OrgID    string `json:"org_id"`
	Kind     string `json:"kind" jsonschema:"staff, department, or location"`
	Name     string `json:"name"`
	Code     string `json:"code,omitempty"`
	ParentID string `json:"parent_id,omitempty"`
	Position string `json:"position,omitempty"`
	Contact  string `json:"contact,omitempty"`
	Notes    string `json:"notes,omitempty"`
	Key      string `json:"request_key"`
}
type mcpDirectoryUpdate struct {
	mcpDirectoryCreate
	ID      string `json:"id"`
	Version int    `json:"version" jsonschema:"Current record version"`
}

type mcpInventoryList struct {
	OrgID      string `json:"org_id" jsonschema:"Organization ID from list_organizations"`
	Kind       string `json:"kind,omitempty"`
	Allocation string `json:"allocation,omitempty"`
	Q          string `json:"q,omitempty"`
	Archived   bool   `json:"archived,omitempty"`
	Offset     int    `json:"offset,omitempty"`
}
type mcpInventoryID struct {
	OrgID  string `json:"org_id"`
	ID     string `json:"id"`
	Offset int    `json:"offset,omitempty"`
}
type mcpStockList struct {
	OrgID    string `json:"org_id"`
	Q        string `json:"q,omitempty"`
	Archived bool   `json:"archived,omitempty"`
	Low      bool   `json:"low,omitempty"`
	Offset   int    `json:"offset,omitempty"`
}
type mcpStockView struct {
	mcpInventoryID
	View string `json:"view,omitempty" jsonschema:"detail, lots or history"`
}
type mcpInventoryWrite struct {
	OrgID   string             `json:"org_id"`
	ID      string             `json:"id,omitempty"`
	Action  string             `json:"action"`
	Version int                `json:"version" jsonschema:"Current version; zero for creation"`
	Key     string             `json:"request_key"`
	Fields  map[string]*string `json:"fields,omitempty"`
}
type mcpLifecycle struct {
	OrgID   string         `json:"org_id"`
	ID      string         `json:"id"`
	Action  string         `json:"action" jsonschema:"move, dispose or transfer"`
	Version int            `json:"version"`
	Key     string         `json:"request_key"`
	Fields  map[string]any `json:"fields"`
}

type mcpLinkWrite struct {
	OrgID         string `json:"org_id"`
	ID            string `json:"id"`
	Version       int    `json:"version"`
	TargetID      string `json:"target_id"`
	TargetVersion *int64 `json:"target_version,omitempty" jsonschema:"Required for a software/device relationship"`
	Kind          string `json:"kind" jsonschema:"asset or runbook"`
	Action        string `json:"action" jsonschema:"add or remove"`
	Key           string `json:"request_key"`
}

func mcpAdd[T any](s *identity, server *mcp.Server, name, action, description string, write bool) {
	closed := false
	destructive := write && strings.HasPrefix(action, "inventory.")
	mcp.AddTool(server, &mcp.Tool{Name: name, Description: description, Annotations: &mcp.ToolAnnotations{ReadOnlyHint: !write, OpenWorldHint: &closed, DestructiveHint: &destructive, IdempotentHint: write}},
		func(ctx context.Context, _ *mcp.CallToolRequest, args T) (*mcp.CallToolResult, any, error) {
			access, ok := ctx.Value(integrationContext{}).(integrationAccess)
			if !ok || write && !access.writable {
				return nil, nil, errors.New("access denied")
			}
			payload, err := json.Marshal(args)
			if err != nil || len(payload) > 7<<20 {
				return nil, nil, errors.New("invalid arguments")
			}
			var out json.RawMessage
			query := "SELECT mirv_kb.integration_call($1,$2,$3::jsonb)"
			if strings.HasPrefix(action, "inventory.") {
				query = "SELECT mirv_inv.integration_call($1,$2,$3::jsonb)"
			}
			if action == "inventory.links" || action == "inventory.link_write" {
				query = "SELECT mirv_inv.integration_links($1,$2,$3::jsonb)"
			}
			err = s.pool.QueryRow(ctx, query, access.digest, action, payload).Scan(&out)
			if err != nil {
				var pe *pgconn.PgError
				if errors.As(err, &pe) {
					switch pe.Code {
					case "42501", "M0010":
						return nil, nil, errors.New("record unavailable or access denied")
					case "M0011", "M0014", "M0001", "M0025", "M0026", "M0028", "M0029", "23505":
						return nil, nil, errors.New("revision, state or request-key conflict")
					case "22023", "22P02", "22008", "22003", "23514":
						return nil, nil, errors.New("invalid arguments")
					}
				}
				return nil, nil, errors.New("operation unavailable")
			}
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(out)}}}, nil, nil
		})
}
func (s *identity) mcpServer(write bool) *mcp.Server {
	server := mcp.NewServer(&mcp.Implementation{Name: "M.I.R.V. Runbooks", Version: version}, nil)
	mcpAdd[mcpPage](s, server, "list_collections", "collections", "List active accessible collections in authorized organizations and standalone domains.", false)
	mcpAdd[mcpSearch](s, server, "search_documents", "documents", "Search active accessible documents. Results contain IDs and revisions; page size 100.", false)
	mcpAdd[mcpDocument](s, server, "get_document", "document", "Read one accessible document including Markdown and current revision.", false)
	mcpAdd[mcpHistory](s, server, "list_revisions", "history", "List historical revisions of an accessible document.", false)
	mcpAdd[mcpRevision](s, server, "get_revision", "revision", "Read one exact historical revision of an accessible document.", false)
	mcpAdd[mcpOrgList](s, server, "list_organizations", "org.list", "List/search active organizations in the credential scope.", false)
	mcpAdd[mcpDirectoryList](s, server, "list_directory", "directory.list", "List/search staff, departments or locations in allowed organizations.", false)
	mcpAdd[mcpInventoryList](s, server, "list_assets", "inventory.assets", "Search inventory assets in one authorized organization; page size 100.", false)
	mcpAdd[mcpInventoryID](s, server, "get_asset", "inventory.asset", "Read an asset card by ID and explicit organization.", false)
	mcpAdd[mcpInventoryID](s, server, "list_asset_history", "inventory.history", "Read authorized historical snapshots; page size 100.", false)
	mcpAdd[mcpInventoryID](s, server, "list_asset_components", "inventory.components", "List installed components of a host.", false)
	mcpAdd[mcpStockList](s, server, "list_stock", "inventory.stock", "Search quantitative stock, optionally low balances.", false)
	mcpAdd[mcpInventoryID](s, server, "list_asset_links", "inventory.links", "List authorized software/device and Runbook links. Vault links are not exposed.", false)
	mcpAdd[mcpStockView](s, server, "get_stock", "inventory.stock_detail", "Read quantitative stock item, lots or history.", false)
	if write {
		mcpAdd[mcpLinkWrite](s, server, "write_asset_link", "inventory.link_write", "Add or remove software/device or Runbook link. Use current source version, target asset version if applicable, and request key.", true)
		mcpAdd[mcpInventoryWrite](s, server, "write_asset", "inventory.write", "Create, update, archive or restore an asset. Fields are strings or null. Use current version and unique request key.", true)
		mcpAdd[mcpLifecycle](s, server, "asset_lifecycle", "inventory.lifecycle", "Move a component, record disposition or transfer assets to another allowed organization; exact fields and current versions required.", true)
		mcpAdd[mcpInventoryWrite](s, server, "write_stock", "inventory.stock_write", "Create/update or receive, consume, return, move, adjust, extract, dispose, archive or restore a material. Decimal quantities are strings; supply current version and request key.", true)
		mcpAdd[mcpOrgCreate](s, server, "create_organization", "org.create", "Create organization as instance administrator using an all/exclude scope.", true)
		mcpAdd[mcpOrgRename](s, server, "rename_organization", "org.rename", "Rename an authorized organization with expected current name and request key.", true)
		mcpAdd[mcpDirectoryCreate](s, server, "create_directory_record", "directory.create", "Create a staff, department or location record in an allowed organization.", true)
		mcpAdd[mcpDirectoryUpdate](s, server, "update_directory_record", "directory.update", "Replace directory attributes using current version; omit optional fields to clear them.", true)
		mcpAdd[mcpCollectionCreate](s, server, "create_collection", "collection.create", "Create a collection in the authorized organization.", true)
		mcpAdd[mcpDocumentCreate](s, server, "create_document", "document.create", "Create a Markdown document in an accessible collection.", true)
		mcpAdd[mcpDocumentUpdate](s, server, "update_document", "document.update", "Save a new revision without overwriting history; requires current revision and request key.", true)
	}
	return server
}
func (s *identity) registerMCP(mux *http.ServeMux) {
	readServer, writeServer := s.mcpServer(false), s.mcpServer(true)
	transport := mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server {
		if a, ok := r.Context().Value(integrationContext{}).(integrationAccess); ok && a.writable {
			return writeServer
		}
		return readServer
	}, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
	mux.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if origin := r.Header.Get("Origin"); origin != "" && origin != s.origin {
			failure(w, 403, "origin_rejected")
			return
		}
		fields := strings.Fields(r.Header.Get("Authorization"))
		var digest []byte
		var ok bool
		if len(fields) == 2 && strings.EqualFold(fields[0], "Bearer") && strings.HasPrefix(fields[1], "mirv_") {
			digest, ok = tokenDigest(strings.TrimPrefix(fields[1], "mirv_"))
		}
		unauthorized := func() {
			w.Header().Set("WWW-Authenticate", "Bearer realm=\"MIRV\", resource_metadata=\""+s.origin+"/.well-known/oauth-protected-resource/mcp\"")
			failure(w, 401, "unauthenticated")
		}
		if !ok {
			unauthorized()
			return
		}
		var a integrationAccess
		a.digest = digest
		err := s.pool.QueryRow(r.Context(), "SELECT can_write FROM mirv_auth.integration_principal($1) WHERE mirv_auth.integration_resource($1,$2)", digest, s.resource()).Scan(&a.writable)
		if errors.Is(err, pgx.ErrNoRows) {
			unauthorized()
			return
		}
		if err != nil {
			failure(w, 503, "unavailable")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 8<<20)
		transport.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), integrationContext{}, a)))
	})
	mux.HandleFunc("GET /api/v1/integrations/tokens", s.integrationList)
	mux.HandleFunc("POST /api/v1/integrations/tokens", s.integrationCreate)
	mux.HandleFunc("POST /api/v1/integrations/tokens/{id}/revoke", s.integrationRevoke)
}
