-- Snapshots, normalized observations, matching decisions, discrepancies,
-- stock suggestions and organization policies. No Inventory rows are created
-- or modified implicitly by this module.
CREATE TABLE mirv_agent.snapshots (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 org_id uuid NOT NULL REFERENCES mirv.organizations(id),
 agent_id uuid,
 source text NOT NULL CHECK(source IN ('agent','offline')),
 sample_id uuid NOT NULL,
 schema_version integer NOT NULL DEFAULT 1 CHECK(schema_version=1),
 content_sha256 bytea NOT NULL CHECK(octet_length(content_sha256)=32),
 payload bytea NOT NULL,
 payload_bytes integer NOT NULL CHECK(payload_bytes BETWEEN 1 AND 8388608),
 uncompressed_bytes integer NOT NULL CHECK(uncompressed_bytes BETWEEN 1 AND 4194304),
 collected_at timestamptz NOT NULL,
 received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 agent_version text NOT NULL CHECK(length(agent_version) BETWEEN 1 AND 64),
 collector_version text NOT NULL DEFAULT '' CHECK(length(collector_version)<=64),
 warnings jsonb NOT NULL DEFAULT '[]'::jsonb CHECK(jsonb_typeof(warnings)='array'),
 errors jsonb NOT NULL DEFAULT '[]'::jsonb CHECK(jsonb_typeof(errors)='array'),
 summary jsonb NOT NULL DEFAULT '{}'::jsonb CHECK(jsonb_typeof(summary)='object'),
 imported_by uuid REFERENCES mirv.users(id),
 retention_until timestamptz NOT NULL DEFAULT clock_timestamp()+interval '365 days',
 UNIQUE(org_id,sample_id),
 UNIQUE(org_id,id),
 CHECK((source='agent' AND agent_id IS NOT NULL AND imported_by IS NULL)
  OR (source='offline' AND agent_id IS NULL AND imported_by IS NOT NULL)),
 FOREIGN KEY(org_id,agent_id) REFERENCES mirv_agent.agents(org_id,id)
);
CREATE INDEX agent_snapshots_agent ON mirv_agent.snapshots(org_id,agent_id,collected_at DESC,id);
CREATE INDEX agent_snapshots_retention ON mirv_agent.snapshots(org_id,agent_id,retention_until);
CREATE TABLE mirv_agent.observations (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 org_id uuid NOT NULL REFERENCES mirv.organizations(id),
 agent_id uuid,
 snapshot_id uuid NOT NULL,
 entity_kind text NOT NULL CHECK(entity_kind IN ('system','component')),
 facts jsonb NOT NULL DEFAULT '{}'::jsonb CHECK(jsonb_typeof(facts)='object'),
 match_state text NOT NULL DEFAULT 'unmatched' CHECK(match_state IN ('unmatched','matched','ambiguous','conflict','ignored')),
 first_seen_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 last_seen_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 last_snapshot_id uuid NOT NULL,
 version integer NOT NULL DEFAULT 1 CHECK(version>0),
 UNIQUE(org_id,id),
 FOREIGN KEY(org_id,snapshot_id) REFERENCES mirv_agent.snapshots(org_id,id),
 FOREIGN KEY(org_id,last_snapshot_id) REFERENCES mirv_agent.snapshots(org_id,id),
 FOREIGN KEY(org_id,agent_id) REFERENCES mirv_agent.agents(org_id,id)
);
CREATE INDEX agent_observations_org ON mirv_agent.observations(org_id,last_seen_at DESC,id);
CREATE TABLE mirv_agent.observation_identifiers (
 observation_id uuid NOT NULL REFERENCES mirv_agent.observations(id),
 org_id uuid NOT NULL,
 kind text NOT NULL CHECK(length(kind) BETWEEN 1 AND 64),
 value_normalized text NOT NULL CHECK(length(value_normalized) BETWEEN 1 AND 512),
 strength text NOT NULL CHECK(strength IN ('strong','weak')),
 source_key text NOT NULL DEFAULT '' CHECK(length(source_key)<=256),
 PRIMARY KEY(observation_id,kind,value_normalized,strength)
);
CREATE INDEX agent_obs_identifiers_lookup ON mirv_agent.observation_identifiers(org_id,kind,value_normalized);
CREATE TABLE mirv_agent.observation_assets (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 org_id uuid NOT NULL REFERENCES mirv.organizations(id),
 observation_id uuid NOT NULL,
 asset_id uuid NOT NULL REFERENCES mirv_inv.assets(id),
 match_type text NOT NULL CHECK(match_type IN ('auto_strong','manual')),
 evidence jsonb NOT NULL DEFAULT '{}'::jsonb CHECK(jsonb_typeof(evidence)='object'),
 created_by uuid REFERENCES mirv.users(id),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 removed_at timestamptz,
 UNIQUE(org_id,id),
 FOREIGN KEY(org_id,observation_id) REFERENCES mirv_agent.observations(org_id,id)
);
CREATE UNIQUE INDEX agent_observation_active_asset ON mirv_agent.observation_assets(observation_id) WHERE removed_at IS NULL;
CREATE INDEX agent_observation_assets_asset ON mirv_agent.observation_assets(asset_id) WHERE removed_at IS NULL;
CREATE TABLE mirv_agent.discrepancies (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 org_id uuid NOT NULL REFERENCES mirv.organizations(id),
 observation_id uuid NOT NULL,
 asset_id uuid REFERENCES mirv_inv.assets(id),
 snapshot_id uuid NOT NULL,
 kind text NOT NULL CHECK(kind IN ('missing','added','changed','accounting')),
 severity text NOT NULL DEFAULT 'info' CHECK(severity IN ('info','warning','critical')),
 details jsonb NOT NULL DEFAULT '{}'::jsonb CHECK(jsonb_typeof(details)='object'),
 status text NOT NULL DEFAULT 'open' CHECK(status IN ('open','acknowledged','ignored')),
 version integer NOT NULL DEFAULT 1 CHECK(version>0),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 resolved_by uuid REFERENCES mirv.users(id),
 resolved_at timestamptz,
 UNIQUE(org_id,id),
 FOREIGN KEY(org_id,observation_id) REFERENCES mirv_agent.observations(org_id,id),
 FOREIGN KEY(org_id,snapshot_id) REFERENCES mirv_agent.snapshots(org_id,id)
);
CREATE TABLE mirv_agent.stock_suggestions (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 org_id uuid NOT NULL REFERENCES mirv.organizations(id),
 observation_id uuid NOT NULL,
 serial_normalized text NOT NULL DEFAULT '' CHECK(length(serial_normalized)<=512),
 candidate_asset_id uuid REFERENCES mirv_inv.assets(id),
 candidate_stock_item_id uuid REFERENCES mirv_inv.stock_items(id),
 status text NOT NULL DEFAULT 'suggested' CHECK(status IN ('suggested','confirmed','rejected','stale')),
 details jsonb NOT NULL DEFAULT '{}'::jsonb CHECK(jsonb_typeof(details)='object'),
 version integer NOT NULL DEFAULT 1 CHECK(version>0),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 resolved_by uuid REFERENCES mirv.users(id),
 resolved_at timestamptz,
 UNIQUE(org_id,id),
 FOREIGN KEY(org_id,observation_id) REFERENCES mirv_agent.observations(org_id,id)
);
CREATE TABLE mirv_agent.agent_policies (
 org_id uuid PRIMARY KEY REFERENCES mirv.organizations(id),
 auto_create_unrecorded boolean NOT NULL DEFAULT false,
 retention_days integer NOT NULL DEFAULT 365 CHECK(retention_days BETWEEN 1 AND 3650),
 version integer NOT NULL DEFAULT 1 CHECK(version>0),
 updated_by uuid REFERENCES mirv.users(id),
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
ALTER TABLE mirv_agent.snapshots ENABLE ROW LEVEL SECURITY;
ALTER TABLE mirv_agent.snapshots FORCE ROW LEVEL SECURITY;
CREATE POLICY agent_snapshots_deny ON mirv_agent.snapshots USING(false) WITH CHECK(false);
ALTER TABLE mirv_agent.observations ENABLE ROW LEVEL SECURITY;
ALTER TABLE mirv_agent.observations FORCE ROW LEVEL SECURITY;
CREATE POLICY agent_observations_deny ON mirv_agent.observations USING(false) WITH CHECK(false);
ALTER TABLE mirv_agent.observation_identifiers ENABLE ROW LEVEL SECURITY;
ALTER TABLE mirv_agent.observation_identifiers FORCE ROW LEVEL SECURITY;
CREATE POLICY agent_observation_identifiers_deny ON mirv_agent.observation_identifiers USING(false) WITH CHECK(false);
ALTER TABLE mirv_agent.observation_assets ENABLE ROW LEVEL SECURITY;
ALTER TABLE mirv_agent.observation_assets FORCE ROW LEVEL SECURITY;
CREATE POLICY agent_observation_assets_deny ON mirv_agent.observation_assets USING(false) WITH CHECK(false);
ALTER TABLE mirv_agent.discrepancies ENABLE ROW LEVEL SECURITY;
ALTER TABLE mirv_agent.discrepancies FORCE ROW LEVEL SECURITY;
CREATE POLICY agent_discrepancies_deny ON mirv_agent.discrepancies USING(false) WITH CHECK(false);
ALTER TABLE mirv_agent.stock_suggestions ENABLE ROW LEVEL SECURITY;
ALTER TABLE mirv_agent.stock_suggestions FORCE ROW LEVEL SECURITY;
CREATE POLICY agent_stock_suggestions_deny ON mirv_agent.stock_suggestions USING(false) WITH CHECK(false);
ALTER TABLE mirv_agent.agent_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE mirv_agent.agent_policies FORCE ROW LEVEL SECURITY;
CREATE POLICY agent_policies_deny ON mirv_agent.agent_policies USING(false) WITH CHECK(false);
REVOKE ALL ON ALL TABLES IN SCHEMA mirv_agent FROM PUBLIC,mirv_runtime;

CREATE FUNCTION mirv_agent.normalize_value(p_text text) RETURNS text
 LANGUAGE sql IMMUTABLE SET search_path=pg_catalog AS $$
 SELECT lower(regexp_replace(coalesce(p_text,''),'[^A-Za-z0-9]','','g'))
$$;
CREATE FUNCTION mirv_agent.asset_candidates(p_org uuid,p_obs uuid) RETURNS jsonb
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT coalesce(jsonb_agg(jsonb_build_object('asset_id',a.id,'name',a.name,'serial_number',a.serial_number,'accounting',a.accounting,'archived_at',a.archived_at) ORDER BY a.name,a.id),'[]'::jsonb)
 FROM mirv_inv.assets a
 WHERE a.org_id=p_org AND a.archived_at IS NULL
 AND EXISTS (
  SELECT 1 FROM mirv_agent.observation_identifiers i
  WHERE i.observation_id=p_obs AND i.org_id=p_org AND (
   (i.kind IN ('serial','uuid','asset_tag','inventory_number') AND i.value_normalized <> '' AND (i.value_normalized=mirv_agent.normalize_value(a.serial_number) OR i.value_normalized=mirv_agent.normalize_value(a.inventory_number)))
   OR (i.kind IN ('hostname','name') AND i.value_normalized <> '' AND i.value_normalized=mirv_agent.normalize_value(a.name))
  )
 )
$$;
CREATE FUNCTION mirv_agent.process_observations(p_org uuid,p_agent uuid,p_snapshot uuid,p_observations jsonb)
 RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE item record; ident record; oid uuid; strong_count integer; strong_id uuid; candidate jsonb; first_candidate uuid; first_name text; facts jsonb; hostname text; serial text;
 BEGIN
 IF p_observations IS NULL OR jsonb_typeof(p_observations)<>'array' OR jsonb_array_length(p_observations)>5000 THEN
  RAISE EXCEPTION 'invalid observations' USING ERRCODE='22023';
 END IF;
 FOR item IN SELECT x.kind,x.facts,x.identifiers FROM jsonb_to_recordset(p_observations) AS x(kind text,facts jsonb,identifiers jsonb) LOOP
  IF item.kind IS NULL OR item.kind NOT IN ('system','component') OR item.facts IS NULL OR jsonb_typeof(item.facts)<>'object'
   OR octet_length(item.facts::text)>65536 OR item.identifiers IS NULL OR jsonb_typeof(item.identifiers)<>'array' OR jsonb_array_length(item.identifiers)>256
  THEN RAISE EXCEPTION 'invalid observation' USING ERRCODE='22023'; END IF;
  INSERT INTO mirv_agent.observations(org_id,agent_id,snapshot_id,entity_kind,facts,last_snapshot_id)
  VALUES(p_org,p_agent,p_snapshot,item.kind,item.facts,p_snapshot) RETURNING id INTO oid;
  FOR ident IN SELECT x.kind,x.value,x.strength,x.source_key FROM jsonb_to_recordset(item.identifiers) AS x(kind text,value text,strength text,source_key text) LOOP
   IF ident.kind IS NULL OR length(ident.kind) NOT BETWEEN 1 AND 64 OR ident.strength IS NULL OR ident.strength NOT IN ('strong','weak')
    OR ident.value IS NULL OR length(ident.value)>512
   THEN RAISE EXCEPTION 'invalid identifier' USING ERRCODE='22023'; END IF;
   INSERT INTO mirv_agent.observation_identifiers(observation_id,org_id,kind,value_normalized,strength,source_key)
   VALUES(oid,p_org,ident.kind,mirv_agent.normalize_value(ident.value),ident.strength,coalesce(ident.source_key,''))
   ON CONFLICT DO NOTHING;
  END LOOP;
  SELECT a.id,a.name INTO first_candidate,first_name FROM mirv_inv.assets a
  WHERE a.org_id=p_org AND a.archived_at IS NULL AND EXISTS(
   SELECT 1 FROM mirv_agent.observation_identifiers i
   WHERE i.observation_id=oid AND i.strength='strong'
   AND i.kind IN ('serial','uuid','asset_tag','inventory_number')
   AND i.value_normalized<>'' AND (i.value_normalized=mirv_agent.normalize_value(a.serial_number) OR i.value_normalized=mirv_agent.normalize_value(a.inventory_number))
  ) ORDER BY a.id LIMIT 1;
  SELECT count(distinct a.id) INTO strong_count FROM mirv_inv.assets a
  WHERE a.org_id=p_org AND a.archived_at IS NULL AND EXISTS(
   SELECT 1 FROM mirv_agent.observation_identifiers i
   WHERE i.observation_id=oid AND i.strength='strong'
   AND i.kind IN ('serial','uuid','asset_tag','inventory_number')
   AND i.value_normalized<>'' AND (i.value_normalized=mirv_agent.normalize_value(a.serial_number) OR i.value_normalized=mirv_agent.normalize_value(a.inventory_number))
  );
  IF strong_count=1 THEN
   INSERT INTO mirv_agent.observation_assets(org_id,observation_id,asset_id,match_type,evidence)
   VALUES(p_org,oid,first_candidate,'auto_strong',jsonb_build_object('reason','strong_identifier'));
   UPDATE mirv_agent.observations SET match_state='matched' WHERE id=oid;
   hostname:=coalesce(item.facts->>'hostname',item.facts->>'name','');
   IF hostname<>'' AND lower(btrim(hostname))<>lower(btrim(coalesce(first_name,''))) THEN
    INSERT INTO mirv_agent.discrepancies(org_id,observation_id,asset_id,snapshot_id,kind,severity,details)
    VALUES(p_org,oid,first_candidate,p_snapshot,'changed','warning',jsonb_build_object('observed_hostname',hostname,'asset_name',first_name));
   END IF;
  ELSIF strong_count>1 THEN
   UPDATE mirv_agent.observations SET match_state='ambiguous' WHERE id=oid;
  ELSE
   UPDATE mirv_agent.observations SET match_state='unmatched' WHERE id=oid;
   SELECT string_agg(i.value_normalized,',') INTO serial FROM mirv_agent.observation_identifiers i
   WHERE i.observation_id=oid AND i.strength='strong' AND i.kind='serial';
   IF coalesce(serial,'')<>'' THEN
    INSERT INTO mirv_agent.stock_suggestions(org_id,observation_id,serial_normalized,details)
    VALUES(p_org,oid,left(serial,512),jsonb_build_object('reason','unmatched_strong_identifier','hostname',coalesce(item.facts->>'hostname','')));
   END IF;
  END IF;
 END LOOP;
 END
$$;
REVOKE ALL ON FUNCTION mirv_agent.normalize_value(text),mirv_agent.asset_candidates(uuid,uuid),mirv_agent.process_observations(uuid,uuid,uuid,jsonb) FROM PUBLIC;
CREATE FUNCTION mirv_agent.store_snapshot(p_org uuid,p_agent uuid,p_imported uuid,p_source text,p_sample uuid,p_collected timestamptz,p_agent_version text,p_collector_version text,p_content bytea,p_payload bytea,p_payload_bytes integer,p_uncompressed integer,p_summary jsonb,p_observations jsonb)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE existing mirv_agent.snapshots%ROWTYPE; sid uuid; days integer; rec record; result jsonb;
 BEGIN
 IF p_org IS NULL OR p_source IS NULL OR p_source NOT IN ('agent','offline') OR p_sample IS NULL
  OR p_collected IS NULL OR p_agent_version IS NULL OR length(p_agent_version) NOT BETWEEN 1 AND 64
  OR length(coalesce(p_collector_version,''))>64 OR p_content IS NULL OR octet_length(p_content)<>32
  OR p_payload IS NULL OR p_payload_bytes IS NULL OR p_payload_bytes NOT BETWEEN 1 AND 8388608 OR octet_length(p_payload)<>p_payload_bytes
  OR p_uncompressed IS NULL OR p_uncompressed NOT BETWEEN 1 AND 4194304
  OR p_summary IS NULL OR jsonb_typeof(p_summary)<>'object' OR p_observations IS NULL OR jsonb_typeof(p_observations)<>'array'
 THEN RAISE EXCEPTION 'invalid snapshot' USING ERRCODE='22023'; END IF;
 IF NOT EXISTS(SELECT 1 FROM mirv.organizations WHERE id=p_org AND archived_at IS NULL) THEN RAISE EXCEPTION 'invalid organization' USING ERRCODE='22023'; END IF;
 IF p_source='agent' AND (p_agent IS NULL OR p_imported IS NOT NULL) THEN RAISE EXCEPTION 'invalid snapshot' USING ERRCODE='22023'; END IF;
 IF p_source='offline' AND (p_agent IS NOT NULL OR p_imported IS NULL) THEN RAISE EXCEPTION 'invalid snapshot' USING ERRCODE='22023'; END IF;
 SELECT * INTO existing FROM mirv_agent.snapshots WHERE org_id=p_org AND sample_id=p_sample FOR UPDATE;
 IF FOUND THEN
  IF existing.content_sha256<>p_content THEN RAISE EXCEPTION 'snapshot conflict' USING ERRCODE='M0034'; END IF;
  RETURN jsonb_build_object('sample_id',p_sample,'status','duplicate','snapshot_id',existing.id,'received_at',existing.received_at);
 END IF;
 SELECT retention_days INTO days FROM mirv_agent.agent_policies WHERE org_id=p_org;
 days:=coalesce(days,365);
 INSERT INTO mirv_agent.snapshots(org_id,agent_id,source,sample_id,content_sha256,payload,payload_bytes,uncompressed_bytes,collected_at,agent_version,collector_version,warnings,errors,summary,imported_by,retention_until)
 VALUES(p_org,p_agent,p_source,p_sample,p_content,p_payload,p_payload_bytes,p_uncompressed,p_collected,p_agent_version,coalesce(p_collector_version,''),
  coalesce(p_summary->'warnings','[]'::jsonb),coalesce(p_summary->'errors','[]'::jsonb),p_summary,p_imported,clock_timestamp()+make_interval(days=>days))
 RETURNING id INTO sid;
 PERFORM mirv_agent.process_observations(p_org,p_agent,sid,p_observations);
 result:=jsonb_build_object('sample_id',p_sample,'status','accepted','snapshot_id',sid,'received_at',clock_timestamp());
 PERFORM mirv_agent.record_event(p_org,p_agent,CASE WHEN p_source='agent' THEN 'agent' ELSE 'user' END,coalesce(p_agent,p_imported),'snapshot.received','agent_snapshot',sid,
  jsonb_build_object('sample_id',p_sample,'bytes',p_uncompressed,'sha256',encode(p_content,'hex'),'observations',jsonb_array_length(p_observations)));
 RETURN result;
 END
$$;
CREATE FUNCTION mirv_agent.snapshot_store(p_digest bytea,p_sample uuid,p_collected timestamptz,p_agent_version text,p_collector_version text,p_content bytea,p_payload bytea,p_payload_bytes integer,p_uncompressed integer,p_summary jsonb,p_observations jsonb)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE a record; result jsonb;
 BEGIN
 SELECT * INTO a FROM mirv_agent.agent_auth(p_digest);
 IF NOT FOUND THEN RAISE EXCEPTION 'invalid credential' USING ERRCODE='M0031'; END IF;
 IF a.org_archived THEN RAISE EXCEPTION 'organization archived' USING ERRCODE='M0030'; END IF;
 PERFORM mirv_agent.agent_touch(p_digest);
 result:=mirv_agent.store_snapshot(a.org_id,a.agent_id,NULL,'agent',p_sample,p_collected,p_agent_version,p_collector_version,p_content,p_payload,p_payload_bytes,p_uncompressed,p_summary,p_observations);
 IF result->>'status'='duplicate' THEN
  PERFORM mirv_agent.record_event(a.org_id,a.agent_id,'agent',a.agent_id,'snapshot.duplicate','agent_snapshot',(result->>'snapshot_id')::uuid,jsonb_build_object('sample_id',p_sample));
  PERFORM mirv_agent.record_audit(a.org_id,'agent',a.agent_id,'snapshot.duplicate','agent_snapshot',(result->>'snapshot_id')::uuid,jsonb_build_object('sample_id',p_sample));
 ELSIF result->>'status'='accepted' THEN
  PERFORM mirv_agent.record_audit(a.org_id,'agent',a.agent_id,'snapshot.accepted','agent_snapshot',(result->>'snapshot_id')::uuid,jsonb_build_object('sample_id',p_sample));
 END IF;
 RETURN result;
 END
$$;
CREATE FUNCTION mirv_agent.snapshot_receipt(p_digest bytea,p_sample uuid) RETURNS jsonb
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE a record; s mirv_agent.snapshots%ROWTYPE;
 BEGIN
 SELECT * INTO a FROM mirv_agent.agent_auth(p_digest);
 IF NOT FOUND THEN RAISE EXCEPTION 'invalid credential' USING ERRCODE='M0031'; END IF;
 IF a.org_archived THEN RAISE EXCEPTION 'organization archived' USING ERRCODE='M0030'; END IF;
 SELECT * INTO s FROM mirv_agent.snapshots WHERE org_id=a.org_id AND agent_id=a.agent_id AND sample_id=p_sample;
 IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 PERFORM mirv_agent.agent_touch(p_digest);
 RETURN jsonb_build_object('sample_id',s.sample_id,'status','accepted','snapshot_id',s.id,'received_at',s.received_at,'collected_at',s.collected_at,'content_sha256',encode(s.content_sha256,'hex'),'bytes',s.uncompressed_bytes);
 END
$$;
CREATE FUNCTION mirv_agent.import_preview(p_token bytea,p_org uuid,p_sample uuid,p_content bytea,p_strong jsonb)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; role_name text; archived timestamptz; existing mirv_agent.snapshots%ROWTYPE; duplicate boolean:=false; conflict boolean:=false; candidates jsonb;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 role_name:=mirv_dir.org_role(actor,p_org);
 IF actor IS NULL OR role_name IS NULL OR role_name NOT IN ('owner','admin','editor') THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_sample IS NULL OR p_content IS NULL OR octet_length(p_content)<>32 OR p_strong IS NULL OR jsonb_typeof(p_strong)<>'array' OR jsonb_array_length(p_strong)>256
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT archived_at INTO archived FROM mirv.organizations WHERE id=p_org;
 IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 IF archived IS NOT NULL THEN RAISE EXCEPTION 'organization archived' USING ERRCODE='M0030'; END IF;
 SELECT * INTO existing FROM mirv_agent.snapshots WHERE org_id=p_org AND sample_id=p_sample;
 IF FOUND THEN
  duplicate:=(existing.content_sha256=p_content);
  conflict:=NOT duplicate;
 END IF;
 SELECT coalesce(jsonb_agg(jsonb_build_object('asset_id',a.id,'name',a.name,'serial_number',a.serial_number,'accounting',a.accounting) ORDER BY a.name,a.id),'[]'::jsonb) INTO candidates
 FROM mirv_inv.assets a
 WHERE a.org_id=p_org AND a.archived_at IS NULL AND EXISTS(
  SELECT 1 FROM jsonb_array_elements_text(p_strong) v WHERE v<>'' AND (mirv_agent.normalize_value(v)=mirv_agent.normalize_value(a.serial_number) OR mirv_agent.normalize_value(v)=mirv_agent.normalize_value(a.inventory_number))
 );
 RETURN jsonb_build_object('sample_id',p_sample,'content_sha256',encode(p_content,'hex'),'duplicate',duplicate,'conflict',conflict,'candidates',candidates);
 END
$$;
CREATE FUNCTION mirv_agent.import_snapshot(p_token bytea,p_org uuid,p_key text,p_sample uuid,p_collected timestamptz,p_agent_version text,p_collector_version text,p_content bytea,p_expected bytea,p_payload bytea,p_payload_bytes integer,p_uncompressed integer,p_summary jsonb,p_observations jsonb)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; role_name text; archived timestamptz; fp bytea; prior mirv_agent.agent_requests%ROWTYPE; result jsonb; sid uuid; obs record; serial text; hostname text; fields jsonb; created jsonb; asset uuid; auto_create boolean; idx integer:=0;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_org IS NULL OR p_key IS NULL OR p_key !~ '^[A-Za-z0-9_.:-]{1,128}$' OR p_sample IS NULL OR p_content IS NULL OR octet_length(p_content)<>32
  OR (p_expected IS NOT NULL AND (octet_length(p_expected)<>32 OR p_expected<>p_content))
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 role_name:=mirv_dir.org_role(actor,p_org);
 IF role_name IS NULL OR role_name NOT IN ('owner','admin','editor') THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 SELECT archived_at INTO archived FROM mirv.organizations WHERE id=p_org;
 IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 IF archived IS NOT NULL THEN RAISE EXCEPTION 'organization archived' USING ERRCODE='M0030'; END IF;
 fp:=sha256(convert_to(jsonb_build_array('agent.import',p_org,p_sample,encode(p_content,'hex'),p_uncompressed)::text,'UTF8'));
 SELECT * INTO prior FROM mirv_agent.agent_requests q WHERE q.actor_type='user' AND q.actor_id=actor AND q.request_key=p_key;
 IF FOUND THEN
  IF prior.operation<>'agent.import' OR prior.fingerprint<>fp THEN RAISE EXCEPTION 'request conflict' USING ERRCODE='23505'; END IF;
  RETURN prior.result||jsonb_build_object('replayed',true);
 END IF;
 result:=mirv_agent.store_snapshot(p_org,NULL,actor,'offline',p_sample,p_collected,p_agent_version,p_collector_version,p_content,p_payload,p_payload_bytes,p_uncompressed,p_summary,p_observations);
 sid:=(result->>'snapshot_id')::uuid;
 IF result->>'status'='accepted' THEN
  SELECT coalesce(auto_create_unrecorded,false) INTO auto_create FROM mirv_agent.agent_policies WHERE org_id=p_org;
  IF coalesce(auto_create,false) THEN
   FOR obs IN SELECT o.id,o.facts,i.value_normalized AS serial
    FROM mirv_agent.observations o
    JOIN mirv_agent.observation_identifiers i ON i.observation_id=o.id AND i.org_id=o.org_id AND i.strength='strong' AND i.kind='serial'
    WHERE o.org_id=p_org AND o.snapshot_id=sid AND o.entity_kind='system' AND o.match_state='unmatched'
    ORDER BY o.id LIMIT 500
   LOOP
    idx:=idx+1;
    hostname:=coalesce(obs.facts->>'hostname',obs.facts->>'name','Observed device');
    fields:=jsonb_build_object('name',left(hostname,255),'kind','server','serial_number',left(coalesce(obs.serial,''),128),'accounting','unrecorded','notes','Created from offline agent import');
    created:=mirv_inv.write(p_token,p_org,NULL,'create',0,left(p_key,110)||'-auto'||idx::text,fields);
    asset:=nullif(created->>'id','')::uuid;
    IF asset IS NOT NULL THEN
     INSERT INTO mirv_agent.observation_assets(org_id,observation_id,asset_id,match_type,evidence,created_by)
     VALUES(p_org,obs.id,asset,'auto_strong',jsonb_build_object('reason','policy_auto_create','imported',true),actor);
     UPDATE mirv_agent.observations SET match_state='matched',version=version+1 WHERE id=obs.id;
     UPDATE mirv_agent.stock_suggestions SET status='stale',version=version+1,updated_at=clock_timestamp() WHERE org_id=p_org AND observation_id=obs.id AND status='suggested';
    END IF;
   END LOOP;
  END IF;
  PERFORM mirv_agent.record_audit(p_org,'user',actor,'agent.import','agent_snapshot',sid,
   jsonb_build_object('sample_id',p_sample,'sha256',encode(p_content,'hex'),'bytes',p_uncompressed));
 ELSIF result->>'status'='duplicate' THEN
  PERFORM mirv_agent.record_audit(p_org,'user',actor,'agent.import.duplicate','agent_snapshot',sid,
   jsonb_build_object('sample_id',p_sample,'sha256',encode(p_content,'hex')));
 END IF;
 INSERT INTO mirv_agent.agent_requests(actor_type,actor_id,org_id,operation,request_key,fingerprint,result)
 VALUES('user',actor,p_org,'agent.import',p_key,fp,result);
 RETURN result||jsonb_build_object('replayed',false);
 END
$$;
REVOKE ALL ON FUNCTION mirv_agent.store_snapshot(uuid,uuid,uuid,text,uuid,timestamptz,text,text,bytea,bytea,integer,integer,jsonb,jsonb),mirv_agent.snapshot_store(bytea,uuid,timestamptz,text,text,bytea,bytea,integer,integer,jsonb,jsonb),mirv_agent.snapshot_receipt(bytea,uuid),mirv_agent.import_preview(bytea,uuid,uuid,bytea,jsonb),mirv_agent.import_snapshot(bytea,uuid,text,uuid,timestamptz,text,text,bytea,bytea,bytea,integer,integer,jsonb,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mirv_agent.snapshot_store(bytea,uuid,timestamptz,text,text,bytea,bytea,integer,integer,jsonb,jsonb),mirv_agent.snapshot_receipt(bytea,uuid),mirv_agent.import_preview(bytea,uuid,uuid,bytea,jsonb),mirv_agent.import_snapshot(bytea,uuid,text,uuid,timestamptz,text,text,bytea,bytea,bytea,integer,integer,jsonb,jsonb) TO mirv_runtime;
CREATE FUNCTION mirv_agent.admin_snapshots_list(p_token bytea,p_agent uuid,p_offset integer)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; a mirv_agent.agents%ROWTYPE;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_agent IS NULL OR p_offset IS NULL OR p_offset NOT BETWEEN 0 AND 100000 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT * INTO a FROM mirv_agent.agents WHERE id=p_agent;
 IF NOT FOUND OR mirv_dir.org_role(actor,a.org_id) IS NULL THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 RETURN (SELECT coalesce(jsonb_agg(jsonb_build_object('id',s.id,'sample_id',s.sample_id,'source',s.source,'collected_at',s.collected_at,
  'received_at',s.received_at,'agent_version',s.agent_version,'collector_version',s.collector_version,'bytes',s.uncompressed_bytes,
  'payload_bytes',s.payload_bytes,'summary',s.summary,'warnings',s.warnings,'errors',s.errors,'content_sha256',encode(s.content_sha256,'hex'),
  'retention_until',s.retention_until,'imported_by',s.imported_by) ORDER BY s.collected_at DESC,s.id),'[]'::jsonb)
 FROM (SELECT * FROM mirv_agent.snapshots WHERE org_id=a.org_id AND agent_id=p_agent ORDER BY collected_at DESC,id LIMIT 100 OFFSET p_offset) s);
 END
$$;
CREATE FUNCTION mirv_agent.admin_snapshot_detail(p_token bytea,p_agent uuid,p_sample uuid)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; a mirv_agent.agents%ROWTYPE; s mirv_agent.snapshots%ROWTYPE;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL OR p_agent IS NULL OR p_sample IS NULL THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT * INTO a FROM mirv_agent.agents WHERE id=p_agent;
 IF NOT FOUND OR mirv_dir.org_role(actor,a.org_id) IS NULL THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 SELECT * INTO s FROM mirv_agent.snapshots WHERE org_id=a.org_id AND agent_id=p_agent AND sample_id=p_sample;
 IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 RETURN jsonb_build_object('sample_id',s.sample_id,'snapshot_id',s.id,'source',s.source,'collected_at',s.collected_at,'received_at',s.received_at,
  'agent_version',s.agent_version,'collector_version',s.collector_version,'bytes',s.uncompressed_bytes,'payload_gzip_base64',encode(s.payload,'base64'),
  'summary',s.summary,'warnings',s.warnings,'errors',s.errors,'content_sha256',encode(s.content_sha256,'hex'));
 END
$$;
CREATE FUNCTION mirv_agent.discovered_list(p_token bytea,p_org uuid,p_match text,p_query text,p_offset integer)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_org IS NOT NULL AND mirv_dir.org_role(actor,p_org) IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_match IS NULL OR p_match NOT IN ('','unmatched','matched','ambiguous','conflict','ignored')
 OR p_query IS NULL OR length(p_query)>255 OR p_offset IS NULL OR p_offset NOT BETWEEN 0 AND 100000
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 RETURN (SELECT coalesce(jsonb_agg(jsonb_build_object('id',o.id,'org_id',o.org_id,'entity_kind',o.entity_kind,'source',s.source,
   'agent_id',o.agent_id,'snapshot_id',o.snapshot_id,'hostname',coalesce(o.facts->>'hostname',o.facts->>'name',o.facts->>'model',''),
   'facts',o.facts,'match_state',o.match_state,'version',o.version,'first_seen_at',o.first_seen_at,'last_seen_at',o.last_seen_at,
   'identifiers',(SELECT coalesce(jsonb_agg(jsonb_build_object('kind',i.kind,'value',i.value_normalized,'strength',i.strength,'source_key',i.source_key) ORDER BY i.strength DESC,i.kind,i.value_normalized),'[]'::jsonb) FROM mirv_agent.observation_identifiers i WHERE i.observation_id=o.id),
   'strong_identifiers',(SELECT coalesce(jsonb_agg(jsonb_build_object('kind',i.kind,'value',i.value_normalized) ORDER BY i.kind,i.value_normalized),'[]'::jsonb) FROM mirv_agent.observation_identifiers i WHERE i.observation_id=o.id AND i.strength='strong'),
   'candidate_asset_ids',(SELECT coalesce(jsonb_agg(x->>'asset_id' ORDER BY x->>'asset_id'),'[]'::jsonb) FROM jsonb_array_elements(mirv_agent.asset_candidates(o.org_id,o.id)) x),
   'matches',(SELECT coalesce(jsonb_agg(jsonb_build_object('id',m.id,'asset_id',m.asset_id,'match_type',m.match_type,'created_at',m.created_at) ORDER BY m.created_at DESC),'[]'::jsonb) FROM mirv_agent.observation_assets m WHERE m.observation_id=o.id AND m.removed_at IS NULL)
  ) ORDER BY o.last_seen_at DESC,o.id),'[]'::jsonb)
 FROM (SELECT * FROM mirv_agent.observations o WHERE (p_org IS NULL OR o.org_id=p_org) AND mirv_dir.org_role(actor,o.org_id) IS NOT NULL
   AND (p_match='' OR o.match_state=p_match)
   AND (p_query='' OR strpos(lower(coalesce(o.facts::text,'')),lower(p_query))>0)
   ORDER BY o.last_seen_at DESC,o.id LIMIT 100 OFFSET p_offset) o
 JOIN mirv_agent.snapshots s ON s.id=o.snapshot_id);
 END
$$;
CREATE FUNCTION mirv_agent.observation_json(p_id uuid) RETURNS jsonb
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT jsonb_build_object('id',o.id,'org_id',o.org_id,'agent_id',o.agent_id,'snapshot_id',o.snapshot_id,'entity_kind',o.entity_kind,
  'facts',o.facts,'match_state',o.match_state,'version',o.version,'first_seen_at',o.first_seen_at,'last_seen_at',o.last_seen_at,
  'source',s.source,'snapshot_collected_at',s.collected_at,'snapshot_received_at',s.received_at,'snapshot_sample_id',s.sample_id,
  'identifiers',(SELECT coalesce(jsonb_agg(jsonb_build_object('kind',i.kind,'value',i.value_normalized,'strength',i.strength,'source_key',i.source_key) ORDER BY i.strength DESC,i.kind,i.value_normalized),'[]'::jsonb) FROM mirv_agent.observation_identifiers i WHERE i.observation_id=o.id),
  'candidates',mirv_agent.asset_candidates(o.org_id,o.id),
  'matches',(SELECT coalesce(jsonb_agg(jsonb_build_object('id',m.id,'asset_id',m.asset_id,'match_type',m.match_type,'evidence',m.evidence,'created_by',m.created_by,'created_at',m.created_at) ORDER BY m.created_at DESC),'[]'::jsonb) FROM mirv_agent.observation_assets m WHERE m.observation_id=o.id AND m.removed_at IS NULL),
  'discrepancies',(SELECT coalesce(jsonb_agg(jsonb_build_object('id',d.id,'kind',d.kind,'severity',d.severity,'status',d.status,'details',d.details,'version',d.version,'created_at',d.created_at)),'[]'::jsonb) FROM mirv_agent.discrepancies d WHERE d.observation_id=o.id),
  'stock_suggestions',(SELECT coalesce(jsonb_agg(jsonb_build_object('id',g.id,'status',g.status,'serial_normalized',g.serial_normalized,'candidate_asset_id',g.candidate_asset_id,'candidate_stock_item_id',g.candidate_stock_item_id,'version',g.version)),'[]'::jsonb) FROM mirv_agent.stock_suggestions g WHERE g.observation_id=o.id))
 FROM mirv_agent.observations o JOIN mirv_agent.snapshots s ON s.id=o.snapshot_id WHERE o.id=p_id
$$;
CREATE FUNCTION mirv_agent.discovered_detail(p_token bytea,p_id uuid)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; o mirv_agent.observations%ROWTYPE;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL OR p_id IS NULL THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT * INTO o FROM mirv_agent.observations WHERE id=p_id;
 IF NOT FOUND OR mirv_dir.org_role(actor,o.org_id) IS NULL THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 RETURN mirv_agent.observation_json(o.id);
 END
$$;
CREATE FUNCTION mirv_agent.discovered_match(p_token bytea,p_id uuid,p_action text,p_asset uuid,p_key text,p_version integer)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; o mirv_agent.observations%ROWTYPE; role_name text; fp bytea; prior mirv_agent.agent_requests%ROWTYPE; result jsonb;
  fields jsonb; created jsonb; asset uuid; serial text;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_id IS NULL OR p_action IS NULL OR p_action NOT IN ('link_existing','create_asset','ignore','unlink')
  OR p_key IS NULL OR p_key !~ '^[A-Za-z0-9_.:-]{1,128}$' OR p_version IS NULL OR p_version NOT BETWEEN 0 AND 2147483646
  OR (p_action='link_existing' AND p_asset IS NULL) OR (p_action<>'link_existing' AND p_asset IS NOT NULL)
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT * INTO o FROM mirv_agent.observations WHERE id=p_id FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 role_name:=mirv_dir.org_role(actor,o.org_id);
 IF role_name IS NULL OR role_name NOT IN ('owner','admin','editor') THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 fp:=sha256(convert_to(jsonb_build_array('agent.discovered.match',p_id,p_action,p_asset,p_version)::text,'UTF8'));
 SELECT * INTO prior FROM mirv_agent.agent_requests q WHERE q.actor_type='user' AND q.actor_id=actor AND q.request_key=p_key;
 IF FOUND THEN
  IF prior.operation<>'agent.discovered.match' OR prior.fingerprint<>fp THEN RAISE EXCEPTION 'request conflict' USING ERRCODE='23505'; END IF;
  RETURN prior.result;
 END IF;
 IF p_version>0 AND o.version<>p_version THEN RAISE EXCEPTION 'revision conflict' USING ERRCODE='M0011'; END IF;
 IF p_action='link_existing' THEN
  IF NOT EXISTS(SELECT 1 FROM mirv_inv.assets a WHERE a.id=p_asset AND a.org_id=o.org_id AND a.archived_at IS NULL)
  THEN RAISE EXCEPTION 'asset not found' USING ERRCODE='M0010'; END IF;
  UPDATE mirv_agent.observation_assets SET removed_at=clock_timestamp() WHERE observation_id=p_id AND removed_at IS NULL;
  INSERT INTO mirv_agent.observation_assets(org_id,observation_id,asset_id,match_type,evidence,created_by)
  VALUES(o.org_id,p_id,p_asset,'manual',jsonb_build_object('actor_id',actor,'action','link_existing'),actor);
  UPDATE mirv_agent.observations SET match_state='matched',version=version+1 WHERE id=p_id;
 ELSIF p_action='create_asset' THEN
  IF o.entity_kind<>'system' THEN RAISE EXCEPTION 'invalid observation kind' USING ERRCODE='M0014'; END IF;
  IF EXISTS(SELECT 1 FROM mirv_agent.observation_assets m WHERE m.observation_id=p_id AND m.removed_at IS NULL)
  THEN RAISE EXCEPTION 'already matched' USING ERRCODE='M0014'; END IF;
  SELECT i.value_normalized INTO serial FROM mirv_agent.observation_identifiers i WHERE i.observation_id=p_id AND i.kind='serial' AND i.strength='strong' ORDER BY i.value_normalized LIMIT 1;
  fields:=jsonb_build_object('name',left(coalesce(o.facts->>'hostname',o.facts->>'name','Observed device'),255),'kind','server',
   'serial_number',left(coalesce(serial,''),128),'accounting','unrecorded','notes','Created from discovered observation');
  created:=mirv_inv.write(p_token,o.org_id,NULL,'create',0,p_key,fields);
  asset:=nullif(created->>'id','')::uuid;
  IF asset IS NULL THEN RAISE EXCEPTION 'asset creation failed' USING ERRCODE='M0014'; END IF;
  INSERT INTO mirv_agent.observation_assets(org_id,observation_id,asset_id,match_type,evidence,created_by)
  VALUES(o.org_id,p_id,asset,'manual',jsonb_build_object('actor_id',actor,'action','create_asset','request_key',p_key),actor);
  UPDATE mirv_agent.observations SET match_state='matched',version=version+1 WHERE id=p_id;
  UPDATE mirv_agent.stock_suggestions SET status='stale',version=version+1,updated_at=clock_timestamp() WHERE org_id=o.org_id AND observation_id=p_id AND status='suggested';
 ELSIF p_action='ignore' THEN
  UPDATE mirv_agent.observations SET match_state='ignored',version=version+1 WHERE id=p_id;
 ELSE
  UPDATE mirv_agent.observation_assets SET removed_at=clock_timestamp() WHERE observation_id=p_id AND removed_at IS NULL;
  UPDATE mirv_agent.observations SET match_state='unmatched',version=version+1 WHERE id=p_id;
 END IF;
 result:=mirv_agent.observation_json(p_id);
 INSERT INTO mirv_agent.agent_requests(actor_type,actor_id,org_id,operation,request_key,fingerprint,result)
 VALUES('user',actor,o.org_id,'agent.discovered.match',p_key,fp,result);
 PERFORM mirv_agent.record_event(o.org_id,o.agent_id,'user',actor,'agent.discovered.'||p_action,'agent_observation',p_id,jsonb_build_object('asset_id',p_asset));
 PERFORM mirv_agent.record_audit(o.org_id,'user',actor,'agent.discovered.'||p_action,'agent_observation',p_id,jsonb_build_object('asset_id',p_asset));
 RETURN result;
 END
$$;
REVOKE ALL ON FUNCTION mirv_agent.admin_snapshots_list(bytea,uuid,integer),mirv_agent.admin_snapshot_detail(bytea,uuid,uuid),mirv_agent.discovered_list(bytea,uuid,text,text,integer),mirv_agent.observation_json(uuid),mirv_agent.discovered_detail(bytea,uuid),mirv_agent.discovered_match(bytea,uuid,text,uuid,text,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mirv_agent.admin_snapshots_list(bytea,uuid,integer),mirv_agent.admin_snapshot_detail(bytea,uuid,uuid),mirv_agent.discovered_list(bytea,uuid,text,text,integer),mirv_agent.discovered_detail(bytea,uuid),mirv_agent.discovered_match(bytea,uuid,text,uuid,text,integer) TO mirv_runtime;
CREATE FUNCTION mirv_agent.discrepancies_list(p_token bytea,p_org uuid,p_status text,p_offset integer)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_org IS NOT NULL AND mirv_dir.org_role(actor,p_org) IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_status IS NULL OR p_status NOT IN ('','open','acknowledged','ignored') OR p_offset IS NULL OR p_offset NOT BETWEEN 0 AND 100000
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 RETURN (SELECT coalesce(jsonb_agg(jsonb_build_object('id',d.id,'org_id',d.org_id,'observation_id',d.observation_id,'asset_id',d.asset_id,
  'asset_name',a.name,'snapshot_id',d.snapshot_id,'kind',d.kind,'severity',d.severity,'details',d.details,'status',d.status,
  'version',d.version,'created_at',d.created_at,'updated_at',d.updated_at,'resolved_by',d.resolved_by,'resolved_at',d.resolved_at) ORDER BY d.created_at DESC,d.id),'[]'::jsonb)
 FROM (SELECT * FROM mirv_agent.discrepancies d WHERE (p_org IS NULL OR d.org_id=p_org) AND mirv_dir.org_role(actor,d.org_id) IS NOT NULL
   AND (p_status='' OR d.status=p_status) ORDER BY d.created_at DESC,d.id LIMIT 100 OFFSET p_offset) d
 LEFT JOIN mirv_inv.assets a ON a.id=d.asset_id AND a.org_id=d.org_id);
 END
$$;
CREATE FUNCTION mirv_agent.discrepancy_resolve(p_token bytea,p_id uuid,p_action text,p_key text,p_version integer)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; d mirv_agent.discrepancies%ROWTYPE; role_name text; fp bytea; prior mirv_agent.agent_requests%ROWTYPE; result jsonb; new_status text;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_id IS NULL OR p_action IS NULL OR p_action NOT IN ('acknowledge','ignore','open') OR p_key IS NULL OR p_key !~ '^[A-Za-z0-9_.:-]{1,128}$'
  OR p_version IS NULL OR p_version NOT BETWEEN 0 AND 2147483646 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT * INTO d FROM mirv_agent.discrepancies WHERE id=p_id FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 role_name:=mirv_dir.org_role(actor,d.org_id);
 IF role_name IS NULL OR role_name NOT IN ('owner','admin','editor') THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 fp:=sha256(convert_to(jsonb_build_array('agent.discrepancy.resolve',p_id,p_action,p_version)::text,'UTF8'));
 SELECT * INTO prior FROM mirv_agent.agent_requests q WHERE q.actor_type='user' AND q.actor_id=actor AND q.request_key=p_key;
 IF FOUND THEN
  IF prior.operation<>'agent.discrepancy.resolve' OR prior.fingerprint<>fp THEN RAISE EXCEPTION 'request conflict' USING ERRCODE='23505'; END IF;
  RETURN prior.result;
 END IF;
 IF p_version>0 AND d.version<>p_version THEN RAISE EXCEPTION 'revision conflict' USING ERRCODE='M0011'; END IF;
 new_status:=CASE p_action WHEN 'acknowledge' THEN 'acknowledged' WHEN 'ignore' THEN 'ignored' ELSE 'open' END;
 UPDATE mirv_agent.discrepancies SET status=new_status,version=version+1,updated_at=clock_timestamp(),
  resolved_by=CASE WHEN new_status='open' THEN NULL ELSE actor END,resolved_at=CASE WHEN new_status='open' THEN NULL ELSE clock_timestamp() END WHERE id=p_id RETURNING * INTO d;
 result:=jsonb_build_object('id',d.id,'org_id',d.org_id,'status',d.status,'version',d.version,'resolved_by',d.resolved_by,'resolved_at',d.resolved_at);
 INSERT INTO mirv_agent.agent_requests(actor_type,actor_id,org_id,operation,request_key,fingerprint,result)
 VALUES('user',actor,d.org_id,'agent.discrepancy.resolve',p_key,fp,result);
 PERFORM mirv_agent.record_event(d.org_id,NULL,'user',actor,'agent.discrepancy.'||p_action,'agent_discrepancy',p_id,'{}');
 PERFORM mirv_agent.record_audit(d.org_id,'user',actor,'agent.discrepancy.'||p_action,'agent_discrepancy',p_id,'{}');
 RETURN result;
 END
$$;
CREATE FUNCTION mirv_agent.stock_suggestions_list(p_token bytea,p_org uuid,p_status text,p_offset integer)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_org IS NOT NULL AND mirv_dir.org_role(actor,p_org) IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_status IS NULL OR p_status NOT IN ('','suggested','confirmed','rejected','stale') OR p_offset IS NULL OR p_offset NOT BETWEEN 0 AND 100000
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 RETURN (SELECT coalesce(jsonb_agg(jsonb_build_object('id',g.id,'org_id',g.org_id,'observation_id',g.observation_id,'serial_normalized',g.serial_normalized,
  'candidate_asset_id',g.candidate_asset_id,'candidate_stock_item_id',g.candidate_stock_item_id,'status',g.status,'details',g.details,
  'version',g.version,'created_at',g.created_at,'updated_at',g.updated_at,'resolved_by',g.resolved_by,'resolved_at',g.resolved_at) ORDER BY g.created_at DESC,g.id),'[]'::jsonb)
 FROM (SELECT * FROM mirv_agent.stock_suggestions g WHERE (p_org IS NULL OR g.org_id=p_org) AND mirv_dir.org_role(actor,g.org_id) IS NOT NULL
   AND (p_status='' OR g.status=p_status) ORDER BY g.created_at DESC,g.id LIMIT 100 OFFSET p_offset) g);
 END
$$;
CREATE FUNCTION mirv_agent.stock_suggestion_resolve(p_token bytea,p_id uuid,p_action text,p_key text,p_version integer)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; g mirv_agent.stock_suggestions%ROWTYPE; role_name text; fp bytea; prior mirv_agent.agent_requests%ROWTYPE; result jsonb; new_status text;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_id IS NULL OR p_action IS NULL OR p_action NOT IN ('confirm','reject') OR p_key IS NULL OR p_key !~ '^[A-Za-z0-9_.:-]{1,128}$'
  OR p_version IS NULL OR p_version NOT BETWEEN 0 AND 2147483646 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT * INTO g FROM mirv_agent.stock_suggestions WHERE id=p_id FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 role_name:=mirv_dir.org_role(actor,g.org_id);
 IF role_name IS NULL OR role_name NOT IN ('owner','admin','editor') THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 fp:=sha256(convert_to(jsonb_build_array('agent.stock_suggestion.resolve',p_id,p_action,p_version)::text,'UTF8'));
 SELECT * INTO prior FROM mirv_agent.agent_requests q WHERE q.actor_type='user' AND q.actor_id=actor AND q.request_key=p_key;
 IF FOUND THEN
  IF prior.operation<>'agent.stock_suggestion.resolve' OR prior.fingerprint<>fp THEN RAISE EXCEPTION 'request conflict' USING ERRCODE='23505'; END IF;
  RETURN prior.result;
 END IF;
 IF p_version>0 AND g.version<>p_version THEN RAISE EXCEPTION 'revision conflict' USING ERRCODE='M0011'; END IF;
 IF g.status<>'suggested' THEN RAISE EXCEPTION 'invalid lifecycle state' USING ERRCODE='M0014'; END IF;
 new_status:=CASE p_action WHEN 'confirm' THEN 'confirmed' ELSE 'rejected' END;
 UPDATE mirv_agent.stock_suggestions SET status=new_status,version=version+1,updated_at=clock_timestamp(),resolved_by=actor,resolved_at=clock_timestamp() WHERE id=p_id RETURNING * INTO g;
 result:=jsonb_build_object('id',g.id,'org_id',g.org_id,'observation_id',g.observation_id,'status',g.status,'version',g.version,'resolved_by',g.resolved_by,'resolved_at',g.resolved_at);
 INSERT INTO mirv_agent.agent_requests(actor_type,actor_id,org_id,operation,request_key,fingerprint,result)
 VALUES('user',actor,g.org_id,'agent.stock_suggestion.resolve',p_key,fp,result);
 PERFORM mirv_agent.record_event(g.org_id,NULL,'user',actor,'agent.stock_suggestion.'||p_action,'agent_stock_suggestion',p_id,'{}');
 PERFORM mirv_agent.record_audit(g.org_id,'user',actor,'agent.stock_suggestion.'||p_action,'agent_stock_suggestion',p_id,'{}');
 RETURN result;
 END
$$;
CREATE FUNCTION mirv_agent.agent_policy_get(p_token bytea,p_org uuid)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; role_name text; pol mirv_agent.agent_policies%ROWTYPE;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 role_name:=mirv_dir.org_role(actor,p_org);
 IF actor IS NULL OR p_org IS NULL OR role_name IS NULL THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 SELECT * INTO pol FROM mirv_agent.agent_policies WHERE org_id=p_org;
 RETURN jsonb_build_object('org_id',p_org,'auto_create_unrecorded',coalesce(pol.auto_create_unrecorded,false),
  'retention_days',coalesce(pol.retention_days,365),'version',coalesce(pol.version,0),'updated_by',pol.updated_by,'updated_at',pol.updated_at,'role',role_name);
 END
$$;
CREATE FUNCTION mirv_agent.agent_policy_put(p_token bytea,p_org uuid,p_auto boolean,p_days integer,p_version integer,p_key text)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; role_name text; pol mirv_agent.agent_policies%ROWTYPE; fp bytea; prior mirv_agent.agent_requests%ROWTYPE; result jsonb; nv integer;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 role_name:=mirv_dir.org_role(actor,p_org);
 IF p_org IS NULL OR role_name IS NULL OR role_name NOT IN ('owner','admin') THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_auto IS NULL OR p_days IS NULL OR p_days NOT BETWEEN 1 AND 3650 OR p_version IS NULL OR p_version NOT BETWEEN 0 AND 2147483646
  OR p_key IS NULL OR p_key !~ '^[A-Za-z0-9_.:-]{1,128}$' THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 IF EXISTS(SELECT 1 FROM mirv.organizations WHERE id=p_org AND archived_at IS NOT NULL) THEN RAISE EXCEPTION 'organization archived' USING ERRCODE='M0030'; END IF;
 fp:=sha256(convert_to(jsonb_build_array('agent.policy.put',p_org,p_auto,p_days,p_version)::text,'UTF8'));
 SELECT * INTO prior FROM mirv_agent.agent_requests q WHERE q.actor_type='user' AND q.actor_id=actor AND q.request_key=p_key;
 IF FOUND THEN
  IF prior.operation<>'agent.policy.put' OR prior.fingerprint<>fp THEN RAISE EXCEPTION 'request conflict' USING ERRCODE='23505'; END IF;
  RETURN prior.result;
 END IF;
 SELECT * INTO pol FROM mirv_agent.agent_policies WHERE org_id=p_org FOR UPDATE;
 IF FOUND THEN
  IF pol.version<>p_version THEN RAISE EXCEPTION 'revision conflict' USING ERRCODE='M0011'; END IF;
  nv:=pol.version+1;
  UPDATE mirv_agent.agent_policies SET auto_create_unrecorded=p_auto,retention_days=p_days,version=nv,updated_by=actor,updated_at=clock_timestamp() WHERE org_id=p_org;
 ELSE
  IF p_version<>0 THEN RAISE EXCEPTION 'revision conflict' USING ERRCODE='M0011'; END IF;
  nv:=1;
  INSERT INTO mirv_agent.agent_policies(org_id,auto_create_unrecorded,retention_days,version,updated_by) VALUES(p_org,p_auto,p_days,nv,actor);
 END IF;
 UPDATE mirv_agent.snapshots SET retention_until=received_at+make_interval(days=>p_days) WHERE org_id=p_org;
 result:=jsonb_build_object('org_id',p_org,'auto_create_unrecorded',p_auto,'retention_days',p_days,'version',nv,'updated_by',actor,'updated_at',clock_timestamp());
 INSERT INTO mirv_agent.agent_requests(actor_type,actor_id,org_id,operation,request_key,fingerprint,result)
 VALUES('user',actor,p_org,'agent.policy.put',p_key,fp,result);
 PERFORM mirv_agent.record_audit(p_org,'user',actor,'agent.policy.update','agent_policy',p_org,jsonb_build_object('auto_create_unrecorded',p_auto,'retention_days',p_days));
 RETURN result;
 END
$$;
REVOKE ALL ON FUNCTION mirv_agent.discrepancies_list(bytea,uuid,text,integer),mirv_agent.discrepancy_resolve(bytea,uuid,text,text,integer),mirv_agent.stock_suggestions_list(bytea,uuid,text,integer),mirv_agent.stock_suggestion_resolve(bytea,uuid,text,text,integer),mirv_agent.agent_policy_get(bytea,uuid),mirv_agent.agent_policy_put(bytea,uuid,boolean,integer,integer,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mirv_agent.discrepancies_list(bytea,uuid,text,integer),mirv_agent.discrepancy_resolve(bytea,uuid,text,text,integer),mirv_agent.stock_suggestions_list(bytea,uuid,text,integer),mirv_agent.stock_suggestion_resolve(bytea,uuid,text,text,integer),mirv_agent.agent_policy_get(bytea,uuid),mirv_agent.agent_policy_put(bytea,uuid,boolean,integer,integer,text) TO mirv_runtime;
