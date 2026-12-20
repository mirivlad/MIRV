-- Artifact metadata, retention cleanup, organization purge integration and
-- MCP integration for the agent module. No private keys are stored.
CREATE TABLE mirv_agent.artifact_releases (
 version text NOT NULL CHECK(length(version) BETWEEN 1 AND 64),
 artifact text NOT NULL CHECK(length(artifact) BETWEEN 1 AND 255 AND artifact ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$'),
 os text NOT NULL CHECK(length(os) BETWEEN 1 AND 64),
 arch text NOT NULL CHECK(length(arch) BETWEEN 1 AND 64),
 sha256 bytea NOT NULL CHECK(octet_length(sha256)=32),
 size_bytes bigint NOT NULL CHECK(size_bytes BETWEEN 1 AND 134217728),
 min_version text NOT NULL CHECK(length(min_version) BETWEEN 1 AND 64),
 key_id text NOT NULL CHECK(length(key_id) BETWEEN 1 AND 128),
 signature text NOT NULL CHECK(length(signature) BETWEEN 1 AND 1024),
 manifest_sha256 bytea NOT NULL CHECK(octet_length(manifest_sha256)=32),
 published_at timestamptz NOT NULL,
 PRIMARY KEY(version,artifact)
);
CREATE INDEX agent_artifacts_platform ON mirv_agent.artifact_releases(os,arch,version);
ALTER TABLE mirv_agent.artifact_releases ENABLE ROW LEVEL SECURITY;
ALTER TABLE mirv_agent.artifact_releases FORCE ROW LEVEL SECURITY;
CREATE POLICY agent_artifacts_deny ON mirv_agent.artifact_releases USING(false) WITH CHECK(false);
REVOKE ALL ON TABLE mirv_agent.artifact_releases FROM PUBLIC,mirv_runtime;

CREATE FUNCTION mirv_agent.artifact_release_json(p_version text,p_artifact text) RETURNS jsonb
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT jsonb_build_object('version',r.version,'artifact',r.artifact,'os',r.os,'arch',r.arch,
  'sha256',encode(r.sha256,'hex'),'size',r.size_bytes,'min_version',r.min_version,
  'key_id',r.key_id,'signature',r.signature,'published_at',r.published_at)
 FROM mirv_agent.artifact_releases r WHERE r.version=p_version AND r.artifact=p_artifact
$$;
CREATE FUNCTION mirv_agent.artifact_sync(p_manifest_sha256 bytea,p_releases jsonb)
 RETURNS integer LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE item jsonb; sha bytea; existing mirv_agent.artifact_releases%ROWTYPE; inserted integer:=0; pub timestamptz;
  v text; a text; o text; ar text; sz bigint; mn text; ki text; sg text;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420113);
 IF p_manifest_sha256 IS NULL OR octet_length(p_manifest_sha256)<>32 OR p_releases IS NULL OR jsonb_typeof(p_releases)<>'array' OR jsonb_array_length(p_releases)>256
 THEN RAISE EXCEPTION 'invalid manifest' USING ERRCODE='22023'; END IF;
 FOR item IN SELECT * FROM jsonb_array_elements(p_releases) LOOP
  IF jsonb_typeof(item)<>'object' THEN RAISE EXCEPTION 'invalid manifest' USING ERRCODE='22023'; END IF;
  v:=item->>'version';a:=item->>'artifact';o:=item->>'os';ar:=item->>'arch';mn:=item->>'min_version';ki:=item->>'key_id';sg:=item->>'signature';
  sz:=coalesce((item->>'size')::bigint,-1);pub:=coalesce((item->>'published_at')::timestamptz,clock_timestamp());
  IF v IS NULL OR a IS NULL OR o IS NULL OR ar IS NULL OR mn IS NULL OR ki IS NULL OR sg IS NULL
   OR (item->>'sha256') IS NULL OR (item->>'sha256') !~ '^[0-9a-f]{64}$' OR length(v) NOT BETWEEN 1 AND 64
   OR length(sg) NOT BETWEEN 1 AND 1024 OR sz NOT BETWEEN 1 AND 134217728
   OR a !~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$'
  THEN RAISE EXCEPTION 'invalid manifest' USING ERRCODE='22023'; END IF;
  sha:=decode(item->>'sha256','hex');
  SELECT * INTO existing FROM mirv_agent.artifact_releases WHERE version=v AND artifact=a;
  IF FOUND THEN
   IF existing.sha256<>sha OR existing.os<>o OR existing.arch<>ar OR existing.size_bytes<>sz
    OR existing.min_version<>mn OR existing.key_id<>ki OR existing.signature<>sg OR existing.manifest_sha256<>p_manifest_sha256
   THEN RAISE EXCEPTION 'immutable artifact conflict' USING ERRCODE='M0014'; END IF;
  ELSE
   INSERT INTO mirv_agent.artifact_releases(version,artifact,os,arch,sha256,size_bytes,min_version,key_id,signature,manifest_sha256,published_at)
   VALUES(v,a,o,ar,sha,sz,mn,ki,sg,p_manifest_sha256,pub);
   inserted:=inserted+1;
  END IF;
 END LOOP;
 RETURN inserted;
 END
$$;
CREATE FUNCTION mirv_agent.artifact_list() RETURNS jsonb
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT coalesce(jsonb_agg(mirv_agent.artifact_release_json(r.version,r.artifact) ORDER BY r.published_at DESC,r.version DESC,r.artifact),'[]'::jsonb)
 FROM mirv_agent.artifact_releases r
$$;
CREATE FUNCTION mirv_agent.artifact_for_update(p_digest bytea,p_command uuid,p_artifact text)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE a record; c mirv_agent.commands%ROWTYPE; r mirv_agent.artifact_releases%ROWTYPE; result jsonb;
 BEGIN
 SELECT * INTO a FROM mirv_agent.agent_auth(p_digest);
 IF NOT FOUND THEN RAISE EXCEPTION 'invalid credential' USING ERRCODE='M0031'; END IF;
 IF a.org_archived THEN RAISE EXCEPTION 'organization archived' USING ERRCODE='M0030'; END IF;
 IF p_command IS NULL OR p_artifact IS NULL OR p_artifact !~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$' THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 IF NOT mirv_agent.touch_limit('agent:artifact:'||encode(p_digest,'hex'),120,60) THEN RAISE EXCEPTION 'rate limited' USING ERRCODE='M0038'; END IF;
 SELECT * INTO c FROM mirv_agent.commands WHERE id=p_command AND org_id=a.org_id AND agent_id=a.agent_id AND kind='update';
 IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 IF c.cancel_requested OR c.state NOT IN ('delivered','accepted','running') OR (c.expires_at IS NOT NULL AND c.expires_at<=clock_timestamp())
 THEN RAISE EXCEPTION 'command unavailable' USING ERRCODE='M0015'; END IF;
 IF c.payload->>'artifact' IS DISTINCT FROM p_artifact THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 SELECT * INTO r FROM mirv_agent.artifact_releases WHERE version=c.payload->>'version' AND artifact=p_artifact;
 IF NOT FOUND OR r.os<>c.payload->>'os' OR r.arch<>c.payload->>'arch' OR encode(r.sha256,'hex')<>c.payload->>'sha256'
  OR r.size_bytes<>(c.payload->>'size')::bigint OR r.min_version<>c.payload->>'min_version' OR r.key_id<>c.payload->>'key_id' OR r.signature<>c.payload->>'signature'
 THEN RAISE EXCEPTION 'artifact unavailable' USING ERRCODE='M0014'; END IF;
 PERFORM mirv_agent.agent_touch(p_digest);
 result:=mirv_agent.artifact_release_json(r.version,r.artifact);
 RETURN result;
 END
$$;
REVOKE ALL ON FUNCTION mirv_agent.artifact_release_json(text,text),mirv_agent.artifact_sync(bytea,jsonb),mirv_agent.artifact_list(),mirv_agent.artifact_for_update(bytea,uuid,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mirv_agent.artifact_sync(bytea,jsonb),mirv_agent.artifact_list(),mirv_agent.artifact_for_update(bytea,uuid,text) TO mirv_runtime;

CREATE TABLE mirv_agent.artifact_sync_events (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 actor_id uuid NOT NULL,
 manifest_sha256 bytea NOT NULL CHECK(octet_length(manifest_sha256)=32),
 inserted_count integer NOT NULL CHECK(inserted_count>=0),
 occurred_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
ALTER TABLE mirv_agent.artifact_sync_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE mirv_agent.artifact_sync_events FORCE ROW LEVEL SECURITY;
CREATE POLICY agent_artifact_sync_events_deny ON mirv_agent.artifact_sync_events USING(false) WITH CHECK(false);
REVOKE ALL ON TABLE mirv_agent.artifact_sync_events FROM PUBLIC,mirv_runtime;

CREATE FUNCTION mirv_agent.artifact_sync_admin(p_token bytea,p_manifest_sha256 bytea,p_releases jsonb)
 RETURNS integer LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; inst boolean; inserted integer;
 BEGIN
 SELECT id,instance_admin INTO actor,inst FROM mirv_auth.session_user(p_token);
 IF actor IS NULL OR NOT coalesce(inst,false) THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 inserted:=mirv_agent.artifact_sync(p_manifest_sha256,p_releases);
 INSERT INTO mirv_agent.artifact_sync_events(actor_id,manifest_sha256,inserted_count)
 VALUES(actor,p_manifest_sha256,inserted);
 RETURN inserted;
 END
$$;
REVOKE ALL ON FUNCTION mirv_agent.artifact_sync_admin(bytea,bytea,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mirv_agent.artifact_sync_admin(bytea,bytea,jsonb) TO mirv_runtime;

CREATE FUNCTION mirv_agent.public_artifact_request(p_bucket text) RETURNS boolean
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 BEGIN
 IF p_bucket IS NULL OR length(p_bucket) NOT BETWEEN 1 AND 200 THEN
  RAISE EXCEPTION 'invalid input' USING ERRCODE='22023';
 END IF;
 RETURN mirv_agent.touch_limit('agent:artifacts:'||p_bucket,120,60);
 END
$$;
REVOKE ALL ON FUNCTION mirv_agent.public_artifact_request(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mirv_agent.public_artifact_request(text) TO mirv_runtime;
CREATE FUNCTION mirv_agent.retention_cleanup(p_now timestamptz DEFAULT clock_timestamp()) RETURNS jsonb
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE rec record; snapshots_deleted integer:=0; observations_deleted integer:=0; requests_deleted integer:=0; obs_count integer:=0;
 BEGIN
 IF p_now IS NULL THEN RAISE EXCEPTION 'invalid time' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(736420114);
 FOR rec IN
  SELECT s.id,s.org_id FROM mirv_agent.snapshots s
  LEFT JOIN mirv_agent.agent_policies p ON p.org_id=s.org_id
  WHERE s.received_at < p_now - make_interval(days=>coalesce(p.retention_days,365))
   AND s.id NOT IN (
    (SELECT DISTINCT ON (x.org_id,x.agent_id) x.id FROM mirv_agent.snapshots x WHERE x.agent_id IS NOT NULL
      ORDER BY x.org_id,x.agent_id,x.collected_at DESC,x.received_at DESC,x.id DESC)
    UNION ALL
    (SELECT DISTINCT ON (x.org_id) x.id FROM mirv_agent.snapshots x WHERE x.agent_id IS NULL
      ORDER BY x.org_id,x.collected_at DESC,x.received_at DESC,x.id DESC)
   )
  ORDER BY s.received_at,s.id FOR UPDATE OF s
 LOOP
  UPDATE mirv_agent.observations o SET last_snapshot_id=o.snapshot_id
   WHERE o.org_id=rec.org_id AND o.last_snapshot_id=rec.id AND o.snapshot_id<>rec.id;
  DELETE FROM mirv_agent.observation_assets m
   WHERE m.org_id=rec.org_id AND m.observation_id IN (SELECT id FROM mirv_agent.observations WHERE org_id=rec.org_id AND snapshot_id=rec.id);
  DELETE FROM mirv_agent.discrepancies d
   WHERE d.org_id=rec.org_id AND (d.snapshot_id=rec.id OR d.observation_id IN (SELECT id FROM mirv_agent.observations WHERE org_id=rec.org_id AND snapshot_id=rec.id));
  DELETE FROM mirv_agent.stock_suggestions g
   WHERE g.org_id=rec.org_id AND g.observation_id IN (SELECT id FROM mirv_agent.observations WHERE org_id=rec.org_id AND snapshot_id=rec.id);
  DELETE FROM mirv_agent.observation_identifiers i
   WHERE i.org_id=rec.org_id AND i.observation_id IN (SELECT id FROM mirv_agent.observations WHERE org_id=rec.org_id AND snapshot_id=rec.id);
  DELETE FROM mirv_agent.observations o WHERE o.org_id=rec.org_id AND o.snapshot_id=rec.id;
  GET DIAGNOSTICS obs_count = ROW_COUNT;
  observations_deleted:=observations_deleted+obs_count;
  DELETE FROM mirv_agent.snapshots WHERE id=rec.id;
  snapshots_deleted:=snapshots_deleted+1;
 END LOOP;
 DELETE FROM mirv_agent.agent_rate_limits WHERE window_start < p_now - interval '2 days';
 WITH gone AS (DELETE FROM mirv_agent.agent_requests q WHERE q.created_at < p_now - interval '30 days' RETURNING 1)
  SELECT count(*) INTO requests_deleted FROM gone;
 RETURN jsonb_build_object('snapshots_deleted',snapshots_deleted,'observations_deleted',observations_deleted,'requests_deleted',requests_deleted);
 END
$$;
REVOKE ALL ON FUNCTION mirv_agent.retention_cleanup(timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mirv_agent.retention_cleanup(timestamptz) TO mirv_runtime;
CREATE OR REPLACE FUNCTION mirv_kb.purge_snapshot(p_org uuid) RETURNS jsonb
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 WITH c AS (SELECT id FROM mirv_kb.collections WHERE org_id=p_org),
 d AS (SELECT x.id,x.revision FROM mirv_kb.documents x JOIN c ON x.collection_id=c.id),
 a AS (SELECT x.id FROM mirv_kb.attachments x JOIN d ON x.document_id=d.id),
 records AS (SELECT r.id,r.kind,r.version FROM mirv_dir.records r JOIN mirv_dir.books b ON b.id=r.book_id WHERE b.org_id=p_org),
 assets AS (SELECT id,version FROM mirv_inv.assets WHERE org_id=p_org),
 stock AS (SELECT id,version FROM mirv_inv.stock_items WHERE org_id=p_org),
 keys AS (SELECT id,used_count,revoked_at FROM mirv_agent.registration_keys WHERE org_id=p_org),
 agents AS (SELECT id,version FROM mirv_agent.agents WHERE org_id=p_org),
 groups AS (SELECT id,version FROM mirv_agent.groups WHERE org_id=p_org),
 schedules AS (SELECT id,version FROM mirv_agent.schedules WHERE org_id=p_org),
 snapshots AS (SELECT id,agent_id,content_sha256 FROM mirv_agent.snapshots WHERE org_id=p_org)
 SELECT jsonb_build_object('collections',(SELECT count(*) FROM c),'documents',(SELECT count(*) FROM d),
 'attachments',(SELECT count(*) FROM a),
 'staff',(SELECT count(*) FROM records WHERE kind='staff'),
 'departments',(SELECT count(*) FROM records WHERE kind='department'),
 'locations',(SELECT count(*) FROM records WHERE kind='location'),
 'assets',(SELECT count(*) FROM assets),
 'stock_items',(SELECT count(*) FROM stock),'stock_lots',(SELECT count(*) FROM mirv_inv.stock_lots l JOIN stock s ON s.id=l.item_id),
 'agents',(SELECT count(*) FROM agents),'registration_keys',(SELECT count(*) FROM keys),
 'agent_groups',(SELECT count(*) FROM groups),'agent_schedules',(SELECT count(*) FROM schedules),
 'agent_snapshots',(SELECT count(*) FROM snapshots),
 'snapshot',encode(sha256(convert_to(
 coalesce((SELECT string_agg(id::text,',' ORDER BY id) FROM c),'')||'|'||
 coalesce((SELECT string_agg(id::text||':'||revision::text,',' ORDER BY id) FROM d),'')||'|'||
 coalesce((SELECT string_agg(id::text,',' ORDER BY id) FROM a),'')||
 coalesce((SELECT '|'||string_agg(id::text||':'||version::text,',' ORDER BY id) FROM records),'')||coalesce((SELECT '|inventory|'||string_agg(id::text||':'||version::text,',' ORDER BY id) FROM assets),'')||coalesce((SELECT '|stock|'||string_agg(id::text||':'||version::text,',' ORDER BY id) FROM stock),'')||
 coalesce((SELECT '|agentkeys|'||string_agg(id::text||':'||used_count::text||':'||coalesce(revoked_at::text,''),',' ORDER BY id) FROM keys),'')||
 coalesce((SELECT '|agentagents|'||string_agg(id::text||':'||version::text,',' ORDER BY id) FROM agents),'')||
 coalesce((SELECT '|agentgroups|'||string_agg(id::text||':'||version::text,',' ORDER BY id) FROM groups),'')||
 coalesce((SELECT '|agentschedules|'||string_agg(id::text||':'||version::text,',' ORDER BY id) FROM schedules),'')||
 coalesce((SELECT '|agentsnapshots|'||string_agg(id::text||':'||coalesce(agent_id::text,'')||':'||encode(content_sha256,'hex'),',' ORDER BY id) FROM snapshots),''),'UTF8')),'hex'))
$$;
CREATE OR REPLACE FUNCTION mirv_auth.purge_organization(p_token bytea,p_id uuid,p_mode text,p_confirmation text,p_snapshot text)
 RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; archived timestamptz; prior_actor uuid; prior_mode text;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_mode IS NULL OR p_mode NOT IN ('detach','delete') OR p_confirmation IS DISTINCT FROM p_id::text
 THEN RAISE EXCEPTION 'invalid confirmation' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 SELECT actor_id,mode INTO prior_actor,prior_mode FROM mirv_auth.organization_purges WHERE org_id=p_id;
 IF FOUND THEN
  IF prior_actor<>actor THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
  IF prior_mode<>p_mode THEN RAISE EXCEPTION 'conflict' USING ERRCODE='23505'; END IF;
  RETURN;
 END IF;
 IF NOT EXISTS(SELECT 1 FROM mirv.memberships WHERE org_id=p_id AND user_id=actor AND role='owner')
 THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 SELECT archived_at INTO archived FROM mirv.organizations WHERE id=p_id FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF archived IS NULL THEN RAISE EXCEPTION 'archive required' USING ERRCODE='M0002'; END IF;
 -- Fail closed as modules are added. Each module implements its own
 -- detach/delete handler; agent rows below are operational and removed.
 IF EXISTS(SELECT 1 FROM pg_constraint c
 WHERE c.contype='f' AND c.confrelid='mirv.organizations'::regclass
 AND NOT(c.conrelid='mirv.memberships'::regclass AND c.conname='memberships_org_id_fkey')
 AND NOT(c.conrelid='mirv_kb.collections'::regclass AND c.conname='collections_org_id_fkey')
 AND NOT(c.conrelid='mirv_auth.integration_tokens'::regclass AND c.conname='integration_tokens_org_id_fkey')
 AND NOT(c.conrelid='mirv_dir.books'::regclass AND c.conname='books_org_id_fkey')
 AND NOT(c.conrelid='mirv_vault.keys'::regclass AND c.conname='keys_org_id_fkey')
 AND NOT(c.conrelid='mirv_inv.assets'::regclass AND c.conname='assets_org_id_fkey')
 AND NOT(c.conrelid='mirv_inv.stock_items'::regclass AND c.conname='stock_items_org_id_fkey')
 AND NOT(c.conrelid='mirv_agent.registration_keys'::regclass AND c.conname='registration_keys_org_id_fkey')
 AND NOT(c.conrelid='mirv_agent.agents'::regclass AND c.conname='agents_org_id_fkey')
 AND NOT(c.conrelid='mirv_agent.agent_events'::regclass AND c.conname='agent_events_org_id_fkey')
 AND NOT(c.conrelid='mirv_agent.groups'::regclass AND c.conname='groups_org_id_fkey')
 AND NOT(c.conrelid='mirv_agent.schedules'::regclass AND c.conname='schedules_org_id_fkey')
 AND NOT(c.conrelid='mirv_agent.snapshots'::regclass AND c.conname='snapshots_org_id_fkey')
 AND NOT(c.conrelid='mirv_agent.observations'::regclass AND c.conname='observations_org_id_fkey')
 AND NOT(c.conrelid='mirv_agent.observation_assets'::regclass AND c.conname='observation_assets_org_id_fkey')
 AND NOT(c.conrelid='mirv_agent.discrepancies'::regclass AND c.conname='discrepancies_org_id_fkey')
 AND NOT(c.conrelid='mirv_agent.stock_suggestions'::regclass AND c.conname='stock_suggestions_org_id_fkey')
 AND NOT(c.conrelid='mirv_agent.agent_policies'::regclass AND c.conname='agent_policies_org_id_fkey'))
 THEN RAISE EXCEPTION 'unhandled dependencies' USING ERRCODE='M0003'; END IF;
 IF EXISTS(SELECT 1 FROM mirv_vault.keys WHERE org_id=p_id) THEN RAISE EXCEPTION 'unhandled dependencies' USING ERRCODE='M0003'; END IF;
 IF (EXISTS(SELECT 1 FROM mirv_kb.collections WHERE org_id=p_id) OR EXISTS(SELECT 1 FROM mirv_dir.records r JOIN mirv_dir.books b ON b.id=r.book_id WHERE b.org_id=p_id)
  OR EXISTS(SELECT 1 FROM mirv_inv.assets WHERE org_id=p_id) OR EXISTS(SELECT 1 FROM mirv_inv.stock_items WHERE org_id=p_id)
  OR EXISTS(SELECT 1 FROM mirv_agent.registration_keys WHERE org_id=p_id) OR EXISTS(SELECT 1 FROM mirv_agent.agents WHERE org_id=p_id)
  OR EXISTS(SELECT 1 FROM mirv_agent.groups WHERE org_id=p_id) OR EXISTS(SELECT 1 FROM mirv_agent.schedules WHERE org_id=p_id)
  OR EXISTS(SELECT 1 FROM mirv_agent.snapshots WHERE org_id=p_id) OR EXISTS(SELECT 1 FROM mirv_agent.agent_policies WHERE org_id=p_id)
 )
 AND p_snapshot IS DISTINCT FROM (mirv_kb.purge_snapshot(p_id)->>'snapshot')
 THEN RAISE EXCEPTION 'impact changed' USING ERRCODE='M0012'; END IF;
 -- Agent module handler: operational rows are removed in both modes; agent
 -- registrations cannot be detached from their fixed organization. Minimal
 -- audit and request tombstones remain. Inventory is never cascaded from here.
 UPDATE mirv_agent.agent_requests SET result='{}'::jsonb WHERE org_id=p_id;
 UPDATE mirv_agent.agent_audit_events SET details='{}'::jsonb WHERE org_id=p_id;
 DELETE FROM mirv_agent.discrepancies WHERE org_id=p_id;
 DELETE FROM mirv_agent.stock_suggestions WHERE org_id=p_id;
 DELETE FROM mirv_agent.observation_assets WHERE org_id=p_id;
 DELETE FROM mirv_agent.observation_identifiers i USING mirv_agent.observations o WHERE i.observation_id=o.id AND o.org_id=p_id;
 DELETE FROM mirv_agent.observations WHERE org_id=p_id;
 DELETE FROM mirv_agent.snapshots WHERE org_id=p_id;
 DELETE FROM mirv_agent.command_events WHERE org_id=p_id;
 DELETE FROM mirv_agent.commands WHERE org_id=p_id;
 DELETE FROM mirv_agent.group_members WHERE org_id=p_id;
 DELETE FROM mirv_agent.schedules WHERE org_id=p_id;
 DELETE FROM mirv_agent.groups WHERE org_id=p_id;
 DELETE FROM mirv_agent.agent_credentials WHERE org_id=p_id;
 DELETE FROM mirv_agent.agents WHERE org_id=p_id;
 DELETE FROM mirv_agent.agent_events WHERE org_id=p_id;
 DELETE FROM mirv_agent.registration_keys WHERE org_id=p_id;
 DELETE FROM mirv_agent.agent_policies WHERE org_id=p_id;
 IF p_mode='detach' THEN
  UPDATE mirv_inv.history h SET org_id=NULL,custodian_id=actor
  FROM mirv_inv.assets a WHERE h.asset_id=a.id AND a.org_id=p_id AND h.org_id=p_id;
  INSERT INTO mirv_inv.history(asset_id,version,org_id,custodian_id,actor_id,action,snapshot)
  SELECT a.id,a.version+1,NULL,actor,actor,'detach',mirv_inv.asset_json(a.id)
  FROM mirv_inv.assets a WHERE a.org_id=p_id;
  UPDATE mirv_inv.assets SET org_id=NULL,custodian_id=actor,dir_book_id=NULL,department_id=NULL,location_id=NULL,user_id=NULL,responsible_id=NULL,version=version+1,updated_at=clock_timestamp() WHERE org_id=p_id;
  UPDATE mirv_inv.stock_events e SET org_id=NULL,custodian_id=actor FROM mirv_inv.stock_items i WHERE e.item_id=i.id AND i.org_id=p_id AND e.org_id=p_id;
  UPDATE mirv_inv.stock_lots l SET location_label=coalesce((SELECT name FROM mirv_dir.records WHERE id=l.location_id),l.location_label),location_id=NULL FROM mirv_inv.stock_items i WHERE l.item_id=i.id AND i.org_id=p_id;
  INSERT INTO mirv_inv.stock_events(item_id,version,org_id,custodian_id,actor_id,action,data)
  SELECT id,version+1,NULL,actor,actor,'detach','{}'::jsonb FROM mirv_inv.stock_items WHERE org_id=p_id;
  UPDATE mirv_inv.stock_items SET org_id=NULL,custodian_id=actor,version=version+1,updated_at=clock_timestamp() WHERE org_id=p_id;
  UPDATE mirv_dir.books SET org_id=NULL,custodian_id=actor WHERE org_id=p_id;
  UPDATE mirv_kb.documents d SET acl_users='{}',acl_version=d.acl_version+1 FROM mirv_kb.collections c WHERE d.collection_id=c.id AND c.org_id=p_id;
  UPDATE mirv_kb.collections SET org_id=NULL,custodian_id=actor,acl_users='{}',acl_version=acl_version+1 WHERE org_id=p_id;
 ELSE
  DELETE FROM mirv_inv.history h USING mirv_inv.assets a WHERE h.asset_id=a.id AND a.org_id=p_id;
  DELETE FROM mirv_inv.assets WHERE org_id=p_id;
  DELETE FROM mirv_inv.stock_events e USING mirv_inv.stock_items i WHERE e.item_id=i.id AND i.org_id=p_id;
  DELETE FROM mirv_inv.stock_lots l USING mirv_inv.stock_items i WHERE l.item_id=i.id AND i.org_id=p_id;
  DELETE FROM mirv_inv.stock_items WHERE org_id=p_id;
  DELETE FROM mirv_dir.records r USING mirv_dir.books b WHERE r.book_id=b.id AND b.org_id=p_id;
  DELETE FROM mirv_dir.books WHERE org_id=p_id;
  DELETE FROM mirv_kb.revisions r USING mirv_kb.documents d,mirv_kb.collections c
  WHERE r.document_id=d.id AND d.collection_id=c.id AND c.org_id=p_id;
  DELETE FROM mirv_kb.documents d USING mirv_kb.collections c WHERE d.collection_id=c.id AND c.org_id=p_id;
  DELETE FROM mirv_kb.collections WHERE org_id=p_id;
 END IF;
 INSERT INTO mirv_auth.organization_purges(org_id,actor_id,mode) VALUES(p_id,actor,p_mode);
 INSERT INTO mirv.audit_events(org_id,actor_id,action,object_type,object_id)
 VALUES(p_id,actor,'organization.purge.'||p_mode,'organization',p_id);
 UPDATE mirv_auth.org_requests SET name='' WHERE org_id=p_id;
 DELETE FROM mirv_auth.integration_tokens WHERE org_id=p_id;
 DELETE FROM mirv.memberships WHERE org_id=p_id;
 DELETE FROM mirv.organizations WHERE id=p_id;
 END
$$;
CREATE FUNCTION mirv_agent.diagnostics_report(p_digest bytea,p_report jsonb) RETURNS void
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE ar record;
 BEGIN
 SELECT * INTO ar FROM mirv_agent.agent_auth(p_digest);
 IF NOT FOUND THEN RAISE EXCEPTION 'invalid credential' USING ERRCODE='M0031'; END IF;
 IF ar.org_archived THEN RAISE EXCEPTION 'organization archived' USING ERRCODE='M0030'; END IF;
 IF p_report IS NULL OR jsonb_typeof(p_report)<>'object' OR octet_length(p_report::text)>16384
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 IF NOT mirv_agent.touch_limit('agent:diagnostics:'||encode(p_digest,'hex'),120,60) THEN RAISE EXCEPTION 'rate limited' USING ERRCODE='M0038'; END IF;
 PERFORM mirv_agent.agent_touch(p_digest);
 PERFORM mirv_agent.record_event(ar.org_id,ar.agent_id,'agent',ar.agent_id,'agent.diagnostics','agent',ar.agent_id,jsonb_build_object('agent_version',p_report->>'agent_version'));
 PERFORM mirv_agent.record_audit(ar.org_id,'agent',ar.agent_id,'agent.diagnostics','agent',ar.agent_id,jsonb_build_object('agent_version',p_report->>'agent_version'));
 END
$$;
REVOKE ALL ON FUNCTION mirv_agent.diagnostics_report(bytea,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mirv_agent.diagnostics_report(bytea,jsonb) TO mirv_runtime;
CREATE FUNCTION mirv_agent.integration_call(p_hash bytea,p_action text,p_args jsonb) RETURNS jsonb
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; tid uuid; temporary bytea; result jsonb; org uuid; obj_id uuid; agent_id uuid; target_org uuid;
  need_write boolean; offset_value integer; scope_type text; scope_id uuid; action text; fields jsonb;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT user_id INTO actor FROM mirv_auth.integration_principal(p_hash);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 SELECT t.id INTO tid FROM mirv_auth.integration_tokens t WHERE t.token_hash=p_hash;
 IF p_action IS NULL OR p_args IS NULL OR jsonb_typeof(p_args)<>'object' THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 IF p_action NOT IN (
  'agent.list','agent.get','agent.history','agent.commands','agent.registration_keys','agent.schedules',
  'agent.discovered','agent.discrepancies','agent.stock_suggestions','agent.policy_get',
  'agent.schedule_write','agent.group_write','agent.command_create','agent.command_bulk','agent.command_cancel',
  'agent.discovered_match','agent.discrepancy_resolve','agent.stock_suggestion_resolve','agent.policy_put')
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 org:=nullif(p_args->>'org_id','')::uuid;
 IF org IS NULL THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 need_write:=p_action IN ('agent.schedule_write','agent.group_write','agent.command_create','agent.command_bulk','agent.command_cancel',
  'agent.discovered_match','agent.discrepancy_resolve','agent.stock_suggestion_resolve','agent.policy_put');
 IF NOT mirv_auth.scope_allows(p_hash,org,need_write) THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 obj_id:=nullif(p_args->>'id','')::uuid;
 agent_id:=nullif(p_args->>'agent_id','')::uuid;
 offset_value:=coalesce((p_args->>'offset')::integer,0);
 IF offset_value NOT BETWEEN 0 AND 100000 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 IF p_action IN ('agent.get','agent.history') THEN
  IF obj_id IS NULL OR NOT EXISTS(SELECT 1 FROM mirv_agent.agents a WHERE a.id=obj_id AND a.org_id=org) THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 ELSIF p_action='agent.commands' AND agent_id IS NOT NULL THEN
  IF NOT EXISTS(SELECT 1 FROM mirv_agent.agents a WHERE a.id=agent_id AND a.org_id=org) THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 ELSIF p_action='agent.schedule_write' THEN
  IF obj_id IS NOT NULL THEN
   IF NOT EXISTS(SELECT 1 FROM mirv_agent.schedules s WHERE s.id=obj_id AND s.org_id=org AND s.scope_type<>'global') THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
  ELSE
   scope_type:=coalesce(p_args->>'scope_type','org');
   IF scope_type NOT IN ('org','group','agent') THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
  END IF;
 ELSIF p_action='agent.group_write' THEN
  action:=coalesce(p_args->>'action','create');
  IF action NOT IN ('create','update','delete') THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
  IF action<>'create' AND (obj_id IS NULL OR NOT EXISTS(SELECT 1 FROM mirv_agent.groups g WHERE g.id=obj_id AND g.org_id=org)) THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 ELSIF p_action='agent.command_create' THEN
  IF agent_id IS NULL OR NOT EXISTS(SELECT 1 FROM mirv_agent.agents a WHERE a.id=agent_id AND a.org_id=org) THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 ELSIF p_action='agent.command_cancel' THEN
  IF obj_id IS NULL OR NOT EXISTS(SELECT 1 FROM mirv_agent.commands c WHERE c.id=obj_id AND c.org_id=org) THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 ELSIF p_action='agent.discovered_match' THEN
  IF obj_id IS NULL OR NOT EXISTS(SELECT 1 FROM mirv_agent.observations o WHERE o.id=obj_id AND o.org_id=org) THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 ELSIF p_action='agent.discrepancy_resolve' THEN
  IF obj_id IS NULL OR NOT EXISTS(SELECT 1 FROM mirv_agent.discrepancies d WHERE d.id=obj_id AND d.org_id=org) THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 ELSIF p_action='agent.stock_suggestion_resolve' THEN
  IF obj_id IS NULL OR NOT EXISTS(SELECT 1 FROM mirv_agent.stock_suggestions g WHERE g.id=obj_id AND g.org_id=org) THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 END IF;
 temporary:=sha256(convert_to(gen_random_uuid()::text||gen_random_uuid()::text,'UTF8'));
 INSERT INTO mirv_auth.sessions(token_hash,user_id,expires_at) VALUES(temporary,actor,clock_timestamp()+interval '1 minute');
 IF p_action='agent.list' THEN
  result:=mirv_agent.agents_list(temporary,org,coalesce(p_args->>'status',''),coalesce(p_args->>'os',''),nullif(p_args->>'group_id','')::uuid,coalesce(p_args->>'q',''),offset_value);
 ELSIF p_action='agent.get' THEN result:=mirv_agent.agent_detail(temporary,obj_id);
 ELSIF p_action='agent.history' THEN result:=mirv_agent.agent_history(temporary,obj_id,offset_value);
 ELSIF p_action='agent.commands' THEN
  result:=mirv_agent.commands_list(temporary,org,agent_id,coalesce(p_args->>'state',''),coalesce(p_args->>'kind',''),offset_value);
 ELSIF p_action='agent.registration_keys' THEN
  result:=mirv_agent.registration_keys_list(temporary,org,coalesce(p_args->>'scope',''),coalesce(p_args->>'state',''),offset_value);
 ELSIF p_action='agent.schedules' THEN
  result:=mirv_agent.schedules_list(temporary,org,coalesce(p_args->>'scope_type',''),nullif(p_args->>'scope_id','')::uuid,offset_value);
 ELSIF p_action='agent.discovered' THEN
  result:=mirv_agent.discovered_list(temporary,org,coalesce(p_args->>'match_state',''),coalesce(p_args->>'q',''),offset_value);
 ELSIF p_action='agent.discrepancies' THEN
  result:=mirv_agent.discrepancies_list(temporary,org,coalesce(p_args->>'status',''),offset_value);
 ELSIF p_action='agent.stock_suggestions' THEN
  result:=mirv_agent.stock_suggestions_list(temporary,org,coalesce(p_args->>'status',''),offset_value);
 ELSIF p_action='agent.policy_get' THEN result:=mirv_agent.agent_policy_get(temporary,org);
 ELSIF p_action='agent.schedule_write' THEN
  IF obj_id IS NOT NULL THEN
   result:=mirv_agent.schedule_write(temporary,obj_id,coalesce(p_args->>'action','update'),coalesce(p_args->'fields','{}'::jsonb),coalesce((p_args->>'version')::integer,0),p_args->>'request_key');
  ELSE
   scope_type:=coalesce(p_args->>'scope_type','org');
   scope_id:=CASE WHEN scope_type='org' THEN org ELSE nullif(p_args->>'scope_id','')::uuid END;
   result:=mirv_agent.schedule_create(temporary,scope_type,scope_id,org,coalesce(p_args->>'kind','time'),
    CASE WHEN p_args ? 'interval_seconds' THEN (p_args->>'interval_seconds')::integer ELSE NULL END,
    nullif(p_args->>'time_of_day',''),nullif(p_args->>'cron_expr',''),coalesce(p_args->>'timezone','UTC'),
    coalesce((p_args->>'jitter_seconds')::integer,0),coalesce((p_args->>'enabled')::boolean,true),p_args->>'request_key');
  END IF;
 ELSIF p_action='agent.group_write' THEN
  IF action='create' THEN
   result:=mirv_agent.group_create(temporary,org,p_args->>'name',coalesce(p_args->>'description',''),p_args->>'request_key');
  ELSE
   result:=mirv_agent.group_write(temporary,obj_id,action,coalesce(p_args->>'name',''),coalesce(p_args->>'description',''),coalesce((p_args->>'version')::integer,0),p_args->>'request_key');
  END IF;
 ELSIF p_action='agent.command_create' THEN
  result:=mirv_agent.command_create(temporary,agent_id,coalesce(p_args->>'kind','inventory'),coalesce(p_args->>'reason','manual'),coalesce(p_args->'payload','{}'::jsonb),p_args->>'request_key');
 ELSIF p_action='agent.command_bulk' THEN
  result:=mirv_agent.commands_bulk(temporary,org,(SELECT array_agg(x::uuid) FROM jsonb_array_elements_text(coalesce(p_args->'agent_ids','[]'::jsonb)) x),
   coalesce(p_args->>'kind','inventory'),'bulk',coalesce(p_args->'payload','{}'::jsonb),coalesce((p_args->>'jitter_seconds')::integer,0),
   nullif(p_args->>'expires_at','')::timestamptz,p_args->>'request_key');
 ELSIF p_action='agent.command_cancel' THEN
  result:=mirv_agent.command_cancel(temporary,obj_id,p_args->>'request_key');
 ELSIF p_action='agent.discovered_match' THEN
  result:=mirv_agent.discovered_match(temporary,obj_id,p_args->>'action',nullif(p_args->>'asset_id','')::uuid,p_args->>'request_key',coalesce((p_args->>'version')::integer,0));
 ELSIF p_action='agent.discrepancy_resolve' THEN
  result:=mirv_agent.discrepancy_resolve(temporary,obj_id,p_args->>'action',p_args->>'request_key',coalesce((p_args->>'version')::integer,0));
 ELSIF p_action='agent.stock_suggestion_resolve' THEN
  result:=mirv_agent.stock_suggestion_resolve(temporary,obj_id,p_args->>'action',p_args->>'request_key',coalesce((p_args->>'version')::integer,0));
 ELSE
  result:=mirv_agent.agent_policy_put(temporary,org,(p_args->>'auto_create_unrecorded')::boolean,coalesce((p_args->>'retention_days')::integer,365),coalesce((p_args->>'version')::integer,0),p_args->>'request_key');
 END IF;
 DELETE FROM mirv_auth.sessions WHERE token_hash=temporary;
 UPDATE mirv_auth.integration_tokens SET last_used_at=clock_timestamp() WHERE token_hash=p_hash;
 INSERT INTO mirv_auth.integration_audit(token_id,user_id,org_id,action) VALUES(tid,actor,org,'mcp.'||p_action);
 RETURN result;
 END
$$;
REVOKE ALL ON FUNCTION mirv_agent.integration_call(bytea,text,jsonb) FROM PUBLIC,mirv_runtime;
GRANT EXECUTE ON FUNCTION mirv_agent.integration_call(bytea,text,jsonb) TO mirv_runtime;
