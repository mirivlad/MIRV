-- Forward-only initial schema. Applied atomically by mirv migrate.
CREATE SCHEMA mirv;
REVOKE ALL ON SCHEMA mirv FROM PUBLIC;

CREATE TABLE mirv.users (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 username text NOT NULL UNIQUE CHECK (username = lower(btrim(username)) AND length(username) BETWEEN 1 AND 128),
 display_name text NOT NULL CHECK (length(btrim(display_name)) BETWEEN 1 AND 255),
 disabled boolean NOT NULL DEFAULT false,
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE mirv.organizations (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 name text NOT NULL CHECK (length(btrim(name)) BETWEEN 1 AND 255),
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE mirv.memberships (
 org_id uuid NOT NULL REFERENCES mirv.organizations(id),
 user_id uuid NOT NULL REFERENCES mirv.users(id),
 role text NOT NULL CHECK (role IN ('owner','admin','editor','viewer')),
 created_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY (org_id,user_id)
);
CREATE INDEX memberships_user ON mirv.memberships(user_id,org_id);
CREATE TABLE mirv.audit_events (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 org_id uuid NOT NULL REFERENCES mirv.organizations(id),
 actor_id uuid NOT NULL REFERENCES mirv.users(id),
 action text NOT NULL CHECK (length(action) BETWEEN 1 AND 128),
 object_type text NOT NULL CHECK (length(object_type) BETWEEN 1 AND 128),
 object_id uuid,
 occurred_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX audit_org_time ON mirv.audit_events(org_id,occurred_at DESC,id);

-- Missing/empty context fails closed. These are transaction-local trusted
-- service inputs, not authenticated identity by themselves.
CREATE FUNCTION mirv.actor_id() RETURNS uuid LANGUAGE sql STABLE
 SET search_path = pg_catalog AS $$
 SELECT nullif(current_setting('mirv.actor_id',true),'')::uuid
$$;
CREATE FUNCTION mirv.org_id() RETURNS uuid LANGUAGE sql STABLE
 SET search_path = pg_catalog AS $$
 SELECT nullif(current_setting('mirv.org_id',true),'')::uuid
$$;

ALTER TABLE mirv.users ENABLE ROW LEVEL SECURITY;
ALTER TABLE mirv.users FORCE ROW LEVEL SECURITY;
ALTER TABLE mirv.organizations ENABLE ROW LEVEL SECURITY;
ALTER TABLE mirv.organizations FORCE ROW LEVEL SECURITY;
ALTER TABLE mirv.memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE mirv.memberships FORCE ROW LEVEL SECURITY;
ALTER TABLE mirv.audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE mirv.audit_events FORCE ROW LEVEL SECURITY;

CREATE POLICY users_self ON mirv.users FOR SELECT
 USING (id=mirv.actor_id() AND NOT disabled);
CREATE POLICY membership_self ON mirv.memberships FOR SELECT
 USING (user_id=mirv.actor_id()
 AND EXISTS (SELECT 1 FROM mirv.users u WHERE u.id=mirv.actor_id()));
CREATE POLICY org_member ON mirv.organizations FOR SELECT
 USING (EXISTS (SELECT 1 FROM mirv.memberships m WHERE m.org_id=id));
CREATE POLICY audit_admin_read ON mirv.audit_events FOR SELECT
 USING (org_id=mirv.org_id()
 AND EXISTS (SELECT 1 FROM mirv.memberships m WHERE m.org_id=audit_events.org_id AND m.role IN ('owner','admin')));
CREATE POLICY audit_editor_append ON mirv.audit_events FOR INSERT
 WITH CHECK (org_id=mirv.org_id() AND actor_id=mirv.actor_id()
 AND EXISTS (SELECT 1 FROM mirv.memberships m WHERE m.org_id=audit_events.org_id AND m.role IN ('owner','admin','editor')));
