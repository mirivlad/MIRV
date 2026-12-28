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
	OrgID    string `json:"org_id,omitempty" jsonschema:"Optional organization UUID; omitted lists all authorized domains"`
	Archived bool   `json:"archived,omitempty" jsonschema:"Only archived collections"`
	Outside  bool   `json:"outside,omitempty" jsonschema:"Only standalone collections outside any organization"`
	Offset   int    `json:"offset,omitempty" jsonschema:"Pagination offset, page size 100"`
}
type mcpSearch struct {
	OrgID        string `json:"org_id,omitempty"`
	Q            string `json:"q,omitempty" jsonschema:"Search title and Markdown content"`
	CollectionID string `json:"collection_id,omitempty" jsonschema:"Optional collection UUID"`
	Archived     bool   `json:"archived,omitempty" jsonschema:"Only archived documents, including documents in archived collections"`
	Outside      bool   `json:"outside,omitempty" jsonschema:"Only documents in standalone collections outside any organization"`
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
type mcpCollectionRename struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Version int    `json:"version" jsonschema:"Current collection lifecycle_version"`
	Key     string `json:"request_key"`
}
type mcpLifecycleVersion struct {
	ID      string `json:"id"`
	Version int    `json:"version" jsonschema:"Current lifecycle_version or document revision"`
	Key     string `json:"request_key"`
}
type mcpCollectionMove struct {
	ID          string `json:"id"`
	Destination string `json:"destination" jsonschema:"Destination organization UUID, or shared or restricted for standalone scope"`
	Version     int    `json:"version" jsonschema:"Current collection lifecycle_version"`
	Confirmed   bool   `json:"confirmed" jsonschema:"Must be true to confirm the access-changing move"`
	Key         string `json:"request_key"`
}
type mcpDocumentMove struct {
	ID          string `json:"id"`
	Destination string `json:"destination" jsonschema:"Destination collection UUID"`
	Version     int    `json:"version" jsonschema:"Current document revision"`
	Confirmed   bool   `json:"confirmed" jsonschema:"Must be true to confirm the access-changing move"`
	Key         string `json:"request_key"`
}
type mcpAttachments struct {
	DocumentID string `json:"document_id" jsonschema:"Document UUID"`
}
type mcpAttachment struct {
	ID string `json:"id" jsonschema:"Attachment UUID"`
}
type mcpAttachmentAdd struct {
	DocumentID    string `json:"document_id"`
	Filename      string `json:"filename"`
	MIME          string `json:"mime,omitempty" jsonschema:"Optional application/octet-stream (default), image/png, image/jpeg, image/gif or image/webp"`
	ContentBase64 string `json:"content_base64" jsonschema:"Base64-encoded file bytes; request JSON limit is 7 MiB (about 5 MiB raw)"`
	Key           string `json:"request_key"`
}
type mcpAttachmentDelete struct {
	DocumentID string `json:"document_id"`
	ID         string `json:"id" jsonschema:"Attachment UUID to delete permanently"`
	Key        string `json:"request_key"`
}
type mcpTemplates struct {
	CollectionID string `json:"collection_id"`
	Offset       int    `json:"offset,omitempty" jsonschema:"Pagination offset, page size 100"`
}
type mcpTemplateWrite struct {
	ID      string `json:"id" jsonschema:"Document UUID"`
	Action  string `json:"action" jsonschema:"mark, unmark or instantiate"`
	Title   string `json:"title,omitempty" jsonschema:"New document title for instantiate; empty for mark and unmark"`
	Version int    `json:"version" jsonschema:"Current document revision"`
	Key     string `json:"request_key"`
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
	Stock      bool   `json:"stock,omitempty" jsonschema:"Only warehouse and reserve assets"`
	Offset     int    `json:"offset,omitempty"`
}
type mcpInventoryID struct {
	OrgID  string `json:"org_id"`
	ID     string `json:"id"`
	Offset int    `json:"offset,omitempty"`
}
type mcpInventoryTargets struct {
	OrgID  string `json:"org_id"`
	ID     string `json:"id"`
	Q      string `json:"q,omitempty"`
	Offset int    `json:"offset,omitempty"`
}
type mcpExpiringSoftware struct {
	OrgID  string `json:"org_id"`
	Offset int    `json:"offset,omitempty" jsonschema:"Pagination offset, page size 100"`
}
type mcpAssetLinks struct {
	OrgID  string `json:"org_id"`
	ID     string `json:"id"`
	Kind   string `json:"kind,omitempty" jsonschema:"Optional asset or runbook filter"`
	Q      string `json:"q,omitempty"`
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

type mcpAgentList struct {
	OrgID  string `json:"org_id" jsonschema:"Explicit organization UUID"`
	Status string `json:"status,omitempty"`
	OS     string `json:"os,omitempty"`
	Group  string `json:"group_id,omitempty"`
	Q      string `json:"q,omitempty"`
	Offset int    `json:"offset,omitempty"`
}
type mcpAgentGet struct {
	OrgID string `json:"org_id"`
	ID    string `json:"id"`
}
type mcpAgentHistory struct {
	OrgID  string `json:"org_id"`
	ID     string `json:"id"`
	Offset int    `json:"offset,omitempty"`
}
type mcpAgentRequests struct {
	OrgID   string `json:"org_id"`
	AgentID string `json:"agent_id,omitempty"`
	State   string `json:"state,omitempty"`
	Kind    string `json:"kind,omitempty"`
	Offset  int    `json:"offset,omitempty"`
}
type mcpAgentKeys struct {
	OrgID  string `json:"org_id"`
	Scope  string `json:"scope,omitempty"`
	State  string `json:"state,omitempty"`
	Offset int    `json:"offset,omitempty"`
}
type mcpAgentSchedules struct {
	OrgID     string `json:"org_id"`
	ScopeType string `json:"scope_type,omitempty"`
	ScopeID   string `json:"scope_id,omitempty"`
	Offset    int    `json:"offset,omitempty"`
}
type mcpAgentDiscovered struct {
	OrgID      string `json:"org_id"`
	MatchState string `json:"match_state,omitempty"`
	Q          string `json:"q,omitempty"`
	Offset     int    `json:"offset,omitempty"`
}
type mcpAgentStatusList struct {
	OrgID  string `json:"org_id"`
	Status string `json:"status,omitempty"`
	Offset int    `json:"offset,omitempty"`
}
type mcpAgentOrg struct {
	OrgID string `json:"org_id"`
}
type mcpAgentScheduleWrite struct {
	OrgID           string         `json:"org_id"`
	ID              string         `json:"id,omitempty" jsonschema:"Existing schedule ID for update or delete"`
	Action          string         `json:"action,omitempty" jsonschema:"update or delete when id is set"`
	ScopeType       string         `json:"scope_type,omitempty" jsonschema:"org, group or agent for creation"`
	ScopeID         string         `json:"scope_id,omitempty"`
	Kind            string         `json:"kind,omitempty" jsonschema:"interval, time or cron"`
	IntervalSeconds *int           `json:"interval_seconds,omitempty"`
	TimeOfDay       string         `json:"time_of_day,omitempty"`
	CronExpr        string         `json:"cron_expr,omitempty"`
	Timezone        string         `json:"timezone,omitempty"`
	JitterSeconds   *int           `json:"jitter_seconds,omitempty"`
	Enabled         *bool          `json:"enabled,omitempty"`
	Fields          map[string]any `json:"fields,omitempty" jsonschema:"Changed schedule fields for update; action delete requires empty fields"`
	Version         *int           `json:"version,omitempty"`
	Key             string         `json:"request_key"`
}
type mcpAgentGroupWrite struct {
	OrgID       string `json:"org_id"`
	ID          string `json:"id,omitempty"`
	Action      string `json:"action,omitempty" jsonschema:"create, update or delete"`
	Name        string `json:"name,omitempty"`
	Description string `json:"description,omitempty" jsonschema:"Empty string clears the description"`
	Version     *int   `json:"version,omitempty"`
	Key         string `json:"request_key"`
}
type mcpAgentRequestCreate struct {
	OrgID   string         `json:"org_id"`
	AgentID string         `json:"agent_id"`
	Kind    string         `json:"kind" jsonschema:"inventory, config, diagnostics or update"`
	Reason  string         `json:"reason,omitempty" jsonschema:"manual or bulk"`
	Payload map[string]any `json:"payload,omitempty"`
	Key     string         `json:"request_key"`
}
type mcpAgentRequestBulk struct {
	OrgID         string         `json:"org_id"`
	AgentIDs      []string       `json:"agent_ids"`
	Kind          string         `json:"kind" jsonschema:"inventory, config or diagnostics"`
	Payload       map[string]any `json:"payload,omitempty"`
	JitterSeconds *int           `json:"jitter_seconds,omitempty"`
	Key           string         `json:"request_key"`
}
type mcpAgentRequestCancel struct {
	OrgID string `json:"org_id"`
	ID    string `json:"id"`
	Key   string `json:"request_key"`
}
type mcpAgentDiscoveredMatch struct {
	OrgID   string `json:"org_id"`
	ID      string `json:"id"`
	Action  string `json:"action" jsonschema:"link_existing, create_asset, ignore or unlink"`
	AssetID string `json:"asset_id,omitempty" jsonschema:"Required only for link_existing"`
	Version int    `json:"version,omitempty"`
	Key     string `json:"request_key"`
}
type mcpAgentResolve struct {
	OrgID   string `json:"org_id"`
	ID      string `json:"id"`
	Action  string `json:"action"`
	Version int    `json:"version,omitempty"`
	Key     string `json:"request_key"`
}
type mcpAgentPolicyWrite struct {
	OrgID         string `json:"org_id"`
	AutoCreate    bool   `json:"auto_create_unrecorded"`
	RetentionDays int    `json:"retention_days" jsonschema:"1..3650"`
	Version       int    `json:"version" jsonschema:"0 for initial creation, otherwise current version"`
	Key           string `json:"request_key"`
}

func mcpAdd[T any](s *identity, server *mcp.Server, name, action, description string, write bool) {
	closed := false
	destructive := write && (strings.HasPrefix(action, "inventory.") || strings.HasPrefix(action, "agent.") || action == "attachment.delete")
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
			if strings.HasPrefix(action, "agent.") {
				query = "SELECT mirv_agent.integration_call($1,$2,$3::jsonb)"
			}
			if action == "inventory.links" || action == "inventory.link_write" || action == "inventory.link_targets" {
				query = "SELECT mirv_inv.integration_links($1,$2,$3::jsonb)"
			}
			err = s.pool.QueryRow(ctx, query, access.digest, action, payload).Scan(&out)
			if err != nil {
				var pe *pgconn.PgError
				if errors.As(err, &pe) {
					switch pe.Code {
					case "42501", "M0010":
						return nil, nil, errors.New("record unavailable or access denied")
					case "M0030":
						return nil, nil, errors.New("organization archived")
					case "M0015":
						return nil, nil, errors.New("request unavailable")
					case "M0038":
						return nil, nil, errors.New("rate limited")
					case "M0040":
						return nil, nil, errors.New("duplicate serial number")
					case "M0041":
						return nil, nil, errors.New("duplicate inventory number")
					case "23505":
						switch pe.ConstraintName {
						case "inv_assets_serial_unique":
							return nil, nil, errors.New("duplicate serial number")
						case "inv_assets_inventory_unique":
							return nil, nil, errors.New("duplicate inventory number")
						default:
							return nil, nil, errors.New("revision, state, identifier or request-key conflict")
						}
					case "M0028":
						return nil, nil, errors.New("insufficient stock quantity")
					case "M0029":
						return nil, nil, errors.New("ambiguous stock destination")
					case "M0025":
						return nil, nil, errors.New("invalid parent or composition target")
					case "M0026":
						return nil, nil, errors.New("assembly changed or incomplete")
					case "M0011":
						return nil, nil, errors.New("revision conflict")
					case "M0014":
						return nil, nil, errors.New("lifecycle conflict")
					case "M0013":
						return nil, nil, errors.New("attachment quota exceeded")
					case "M0024":
						return nil, nil, errors.New("template unavailable or incompatible")
					case "M0027":
						return nil, nil, errors.New("incompatible Vault reference in document history")
					case "M0022":
						return nil, nil, errors.New("invalid member")
					case "M0021":
						return nil, nil, errors.New("account disabled")
					case "M0020":
						return nil, nil, errors.New("owner required")
					case "M0023":
						return nil, nil, errors.New("credential changed")
					case "M0001":
						return nil, nil, errors.New("revision, state, identifier or request-key conflict")
					case "22023", "22P02", "22008", "22003", "23514", "M0034", "M0035", "M0036":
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
	mcpAdd[mcpPage](s, server, "list_collections", "collections", "List active or archived accessible collections in authorized organizations and standalone domains; page size 100.", false)
	mcpAdd[mcpSearch](s, server, "search_documents", "documents", "Search active or archived accessible documents. Results contain IDs and revisions; page size 100.", false)
	mcpAdd[mcpDocument](s, server, "get_document", "document", "Read one accessible document including Markdown, template flag, archive state and current revision.", false)
	mcpAdd[mcpHistory](s, server, "list_revisions", "history", "List historical revisions of an accessible document, including archive and move snapshots.", false)
	mcpAdd[mcpRevision](s, server, "get_revision", "revision", "Read one exact historical revision of an accessible document.", false)
	mcpAdd[mcpAttachments](s, server, "list_attachments", "attachments", "List attachment metadata for one accessible document.", false)
	mcpAdd[mcpAttachment](s, server, "get_attachment", "attachment", "Read one accessible attachment as base64 content with filename, MIME type and byte size.", false)
	mcpAdd[mcpTemplates](s, server, "list_templates", "templates", "List eligible reusable templates in an accessible collection; page size 100.", false)
	mcpAdd[mcpOrgList](s, server, "list_organizations", "org.list", "List/search active organizations in the credential scope.", false)
	mcpAdd[mcpDirectoryList](s, server, "list_directory", "directory.list", "List/search staff, departments or locations in allowed organizations.", false)
	mcpAdd[mcpInventoryList](s, server, "list_assets", "inventory.assets", "Search inventory assets in one authorized organization, optionally warehouse/reserve only; page size 100.", false)
	mcpAdd[mcpInventoryID](s, server, "get_asset", "inventory.asset", "Read an asset card by ID and explicit organization, including configuration, software and conflict flags.", false)
	mcpAdd[mcpInventoryID](s, server, "list_asset_history", "inventory.history", "Read authorized historical snapshots and lifecycle events; page size 100.", false)
	mcpAdd[mcpInventoryID](s, server, "list_asset_components", "inventory.components", "List installed components of a host, including archived members; page size 100.", false)
	mcpAdd[mcpInventoryTargets](s, server, "list_asset_targets", "inventory.targets", "List active physical host candidates in the same authorized organization for installing or moving a component; page size 100.", false)
	mcpAdd[mcpExpiringSoftware](s, server, "list_expiring_software", "inventory.expiring", "List retained active software cards in one authorized organization whose license is expired or expires within 30 days, ordered by expiry then ID; page size 100.", false)
	mcpAdd[mcpStockList](s, server, "list_stock", "inventory.stock", "Search quantitative stock items, balances and minimum thresholds in one organization, optionally low balances; page size 100.", false)
	mcpAdd[mcpAssetLinks](s, server, "list_asset_links", "inventory.links", "List authorized software/device and Runbook links with optional kind and query filters. Vault links are not exposed.", false)
	mcpAdd[mcpAssetLinks](s, server, "list_asset_link_targets", "inventory.link_targets", "Search linkable active assets or accessible Runbooks with optional kind and query filters. Vault links are not exposed.", false)
	mcpAdd[mcpStockView](s, server, "get_stock", "inventory.stock_detail", "Read a quantitative stock item, its lots with receipt provenance, or its operation history; lots and history page size 100.", false)
	mcpAdd[mcpAgentList](s, server, "list_agents", "agent.list", "List agents in one explicit authorized organization; page size 100.", false)
	mcpAdd[mcpAgentGet](s, server, "get_agent", "agent.get", "Read one agent registration in the explicit organization.", false)
	mcpAdd[mcpAgentHistory](s, server, "list_agent_history", "agent.history", "Read append-only history of one agent.", false)
	mcpAdd[mcpAgentRequests](s, server, "list_agent_requests", "agent.requests", "List addressed agent requests/history in one organization, optionally for one agent.", false)
	mcpAdd[mcpAgentKeys](s, server, "list_registration_keys", "agent.registration_keys", "List registration key metadata in one organization; secrets and digests are never returned.", false)
	mcpAdd[mcpAgentSchedules](s, server, "list_schedules", "agent.schedules", "List agent schedules visible in one organization.", false)
	mcpAdd[mcpAgentDiscovered](s, server, "list_discovered", "agent.discovered", "List discovered observations in one organization.", false)
	mcpAdd[mcpAgentStatusList](s, server, "list_discrepancies", "agent.discrepancies", "List observation/inventory discrepancies in one organization.", false)
	mcpAdd[mcpAgentStatusList](s, server, "list_stock_suggestions", "agent.stock_suggestions", "List stock suggestions in one organization.", false)
	mcpAdd[mcpAgentStatusList](s, server, "list_inventory_suggestions", "agent.inventory_suggestions", "List composition reconciliation suggestions for Inventory lifecycle operations in one organization.", false)
	mcpAdd[mcpAgentOrg](s, server, "get_agent_policy", "agent.policy_get", "Read agent auto-create and retention policy for one organization.", false)
	if write {
		mcpAdd[mcpLinkWrite](s, server, "write_asset_link", "inventory.link_write", "Add or remove software/device or Runbook link. Use current source version, target asset version if applicable, and request key.", true)
		mcpAdd[mcpInventoryWrite](s, server, "write_asset", "inventory.write", "Create, update, archive or restore an asset. Update replaces editable fields, including software and identity fields; use current version and unique request key. Correcting a conflicting serial or inventory number resolves identifier conflicts.", true)
		mcpAdd[mcpLifecycle](s, server, "asset_lifecycle", "inventory.lifecycle", "Move a component (install/uninstall via target_id+target_version or allocation), record disposition (sale with price/currency, assembly disassembly via children decisions), or transfer assets between allowed organizations; exact fields and current versions required.", true)
		mcpAdd[mcpInventoryWrite](s, server, "write_stock", "inventory.stock_write", "Create/update or receive, consume, return, move, adjust, extract, dispose, archive or restore a material. Decimal quantities are strings; supply current version and request key. Extraction creates one component asset (optional serial_number, manufacturer, component_type, host_id/host_version); stock availability and identifier conflicts are enforced.", true)
		mcpAdd[mcpOrgCreate](s, server, "create_organization", "org.create", "Create organization as instance administrator using an all/exclude scope.", true)
		mcpAdd[mcpOrgRename](s, server, "rename_organization", "org.rename", "Rename an authorized organization with expected current name and request key.", true)
		mcpAdd[mcpDirectoryCreate](s, server, "create_directory_record", "directory.create", "Create a staff, department or location record in an allowed organization.", true)
		mcpAdd[mcpDirectoryUpdate](s, server, "update_directory_record", "directory.update", "Replace directory attributes using current version; omit optional fields to clear them.", true)
		mcpAdd[mcpCollectionCreate](s, server, "create_collection", "collection.create", "Create a collection in the authorized organization or shared/restricted standalone scope.", true)
		mcpAdd[mcpDocumentCreate](s, server, "create_document", "document.create", "Create a Markdown document in an accessible collection.", true)
		mcpAdd[mcpDocumentUpdate](s, server, "update_document", "document.update", "Save a new revision or rename a document by updating title and Markdown without overwriting history; requires current revision and request key.", true)
		mcpAdd[mcpCollectionRename](s, server, "rename_collection", "collection.rename", "Rename a collection using current lifecycle_version and request key; requires owner/admin.", true)
		mcpAdd[mcpLifecycleVersion](s, server, "archive_collection", "collection.archive", "Archive a collection without archiving its documents; requires current lifecycle_version, owner/admin and request key.", true)
		mcpAdd[mcpLifecycleVersion](s, server, "restore_collection", "collection.restore", "Restore an archived collection; requires current lifecycle_version, owner/admin and request key.", true)
		mcpAdd[mcpCollectionMove](s, server, "move_collection", "collection.move", "Move a collection to another authorized organization or shared/restricted standalone scope; requires current lifecycle_version, confirmed=true and request key.", true)
		mcpAdd[mcpLifecycleVersion](s, server, "archive_document", "document.archive", "Archive a document and append an unchanged revision snapshot; requires current revision and request key.", true)
		mcpAdd[mcpLifecycleVersion](s, server, "restore_document", "document.restore", "Restore an archived document and append an unchanged revision snapshot; requires current revision and request key.", true)
		mcpAdd[mcpDocumentMove](s, server, "move_document", "document.move", "Move a document to another accessible collection; requires current revision, confirmed=true and request key.", true)
		mcpAdd[mcpTemplateWrite](s, server, "write_template", "template.write", "Mark or unmark a reusable template (owner/admin) or instantiate it as a new document in the same collection (editor); requires current revision and request key.", true)
		mcpAdd[mcpAttachmentAdd](s, server, "add_attachment", "attachment.upload", "Add an attachment to a document using base64 bytes, filename, optional MIME and request key; subject to transport and attachment quotas.", true)
		mcpAdd[mcpAttachmentDelete](s, server, "delete_attachment", "attachment.delete", "Permanently delete one attachment of a document; current and historical Markdown links are not checked or rewritten and may become broken. Requires document_id, attachment id and request key.", true)
		mcpAdd[mcpAgentScheduleWrite](s, server, "write_schedule", "agent.schedule_write", "Create, update or delete an organization-scoped agent schedule with request key and version.", true)
		mcpAdd[mcpAgentGroupWrite](s, server, "write_group", "agent.group_write", "Create, update or delete an agent group in one organization.", true)
		mcpAdd[mcpAgentRequestCreate](s, server, "create_agent_request", "agent.request_create", "Create one fixed-body agent request using a unique request key.", true)
		mcpAdd[mcpAgentRequestBulk](s, server, "bulk_agent_request", "agent.request_bulk", "Create the same fixed-body request for up to 100 agents in one organization.", true)
		mcpAdd[mcpAgentRequestCancel](s, server, "cancel_agent_request", "agent.request_cancel", "Cancel a pending or running agent request.", true)
		mcpAdd[mcpAgentDiscoveredMatch](s, server, "resolve_discovered_match", "agent.discovered_match", "Link, create, ignore or unlink a discovered observation without cascading Inventory changes.", true)
		mcpAdd[mcpAgentResolve](s, server, "resolve_discrepancy", "agent.discrepancy_resolve", "Acknowledge, ignore or reopen an agent discrepancy.", true)
		mcpAdd[mcpAgentResolve](s, server, "resolve_stock_suggestion", "agent.stock_suggestion_resolve", "Confirm or reject an agent stock suggestion without automatic movement.", true)
		mcpAdd[mcpAgentResolve](s, server, "resolve_inventory_suggestion", "agent.inventory_suggestion_resolve", "Confirm or reject a composition reconciliation suggestion using the existing Inventory lifecycle transaction.", true)
		mcpAdd[mcpAgentPolicyWrite](s, server, "write_agent_policy", "agent.policy_put", "Update agent auto-create and retention policy for one organization.", true)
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
