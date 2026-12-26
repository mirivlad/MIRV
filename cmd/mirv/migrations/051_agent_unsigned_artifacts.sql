-- Remove publisher signing metadata: the configured MIRV server is the trust
-- source. Artifact releases keep version/platform/size/min-version/SHA-256.
DELETE FROM mirv_agent.artifact_releases;

CREATE OR REPLACE FUNCTION mirv_agent.artifact_release_json(p_version text,p_artifact text) RETURNS jsonb
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT jsonb_build_object('version',r.version,'artifact',r.artifact,'os',r.os,'arch',r.arch,
  'sha256',encode(r.sha256,'hex'),'size',r.size_bytes,'min_version',r.min_version,
  'published_at',r.published_at)
 FROM mirv_agent.artifact_releases r WHERE r.version=p_version AND r.artifact=p_artifact
$$;

CREATE OR REPLACE FUNCTION mirv_agent.artifact_sync(p_manifest_sha256 bytea,p_releases jsonb)
 RETURNS integer LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE item jsonb; sha bytea; existing mirv_agent.artifact_releases%ROWTYPE; inserted integer:=0; pub timestamptz;
  v text; a text; o text; ar text; sz bigint; mn text;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420113);
 IF p_manifest_sha256 IS NULL OR octet_length(p_manifest_sha256)<>32 OR p_releases IS NULL OR jsonb_typeof(p_releases)<>'array' OR jsonb_array_length(p_releases)>256
 THEN RAISE EXCEPTION 'invalid manifest' USING ERRCODE='22023'; END IF;
 FOR item IN SELECT * FROM jsonb_array_elements(p_releases) LOOP
  IF jsonb_typeof(item)<>'object' THEN RAISE EXCEPTION 'invalid manifest' USING ERRCODE='22023'; END IF;
  v:=item->>'version';a:=item->>'artifact';o:=item->>'os';ar:=item->>'arch';mn:=item->>'min_version';
  sz:=coalesce((item->>'size')::bigint,-1);pub:=coalesce((item->>'published_at')::timestamptz,clock_timestamp());
  IF v IS NULL OR a IS NULL OR o IS NULL OR ar IS NULL OR mn IS NULL
   OR (item->>'sha256') IS NULL OR (item->>'sha256') !~ '^[0-9a-f]{64}$' OR length(v) NOT BETWEEN 1 AND 64
   OR sz NOT BETWEEN 1 AND 134217728
   OR a !~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$'
   OR length(o) NOT BETWEEN 1 AND 64 OR length(ar) NOT BETWEEN 1 AND 64 OR length(mn) NOT BETWEEN 1 AND 64
  THEN RAISE EXCEPTION 'invalid manifest' USING ERRCODE='22023'; END IF;
  sha:=decode(item->>'sha256','hex');
  SELECT * INTO existing FROM mirv_agent.artifact_releases WHERE version=v AND artifact=a;
  IF FOUND THEN
   IF existing.sha256<>sha OR existing.os<>o OR existing.arch<>ar OR existing.size_bytes<>sz
    OR existing.min_version<>mn OR existing.manifest_sha256<>p_manifest_sha256
   THEN RAISE EXCEPTION 'immutable artifact conflict' USING ERRCODE='M0014'; END IF;
  ELSE
   INSERT INTO mirv_agent.artifact_releases(version,artifact,os,arch,sha256,size_bytes,min_version,manifest_sha256,published_at)
   VALUES(v,a,o,ar,sha,sz,mn,p_manifest_sha256,pub);
   inserted:=inserted+1;
  END IF;
 END LOOP;
 RETURN inserted;
 END
$$;

CREATE OR REPLACE FUNCTION mirv_agent.request_payload_valid(p_kind text,p_payload jsonb) RETURNS boolean
 LANGUAGE sql IMMUTABLE SET search_path=pg_catalog AS $$
 SELECT CASE
  WHEN p_payload IS NULL OR jsonb_typeof(p_payload)<>'object' OR octet_length(p_payload::text)>65536 THEN false
  WHEN p_kind IN ('inventory','config') THEN p_payload='{}'::jsonb
  WHEN p_kind='diagnostics' THEN NOT EXISTS(SELECT 1 FROM jsonb_object_keys(p_payload) k WHERE k<>'checks')
   AND (NOT p_payload ? 'checks' OR (jsonb_typeof(p_payload->'checks')='array' AND jsonb_array_length(p_payload->'checks') BETWEEN 1 AND 5
    AND NOT EXISTS(SELECT 1 FROM jsonb_array_elements_text(p_payload->'checks') c WHERE c NOT IN ('version','config_hash','server_reachable','queue_size','last_errors'))))
  WHEN p_kind='update' THEN NOT EXISTS(SELECT 1 FROM jsonb_object_keys(p_payload) k WHERE k NOT IN ('version','artifact','os','arch','sha256','size','min_version'))
   AND p_payload ?& ARRAY['version','artifact','os','arch','sha256','size','min_version']
   AND jsonb_typeof(p_payload->'size')='number' AND (p_payload->>'size') ~ '^[0-9]{1,12}$' AND (p_payload->>'size')::bigint BETWEEN 1 AND 134217728
   AND (p_payload->>'sha256') ~ '^[0-9a-f]{64}$'
   AND length(coalesce(p_payload->>'version','')) BETWEEN 1 AND 64 AND length(coalesce(p_payload->>'artifact','')) BETWEEN 1 AND 255
   AND length(coalesce(p_payload->>'os','')) BETWEEN 1 AND 64 AND length(coalesce(p_payload->>'arch','')) BETWEEN 1 AND 64
   AND length(coalesce(p_payload->>'min_version','')) BETWEEN 1 AND 64
  ELSE false END
$$;

CREATE OR REPLACE FUNCTION mirv_agent.request_create(p_token bytea,p_agent uuid,p_kind text,p_reason text,p_payload jsonb,p_key text)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; a mirv_agent.agents%ROWTYPE; role_name text; fp bytea; prior mirv_agent.agent_requests%ROWTYPE; result jsonb; rid uuid; archived timestamptz;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_agent IS NULL OR p_kind IS NULL OR p_kind NOT IN ('inventory','config','diagnostics','update')
  OR p_reason IS NULL OR p_reason NOT IN ('manual','bulk') OR NOT mirv_agent.request_payload_valid(p_kind,coalesce(p_payload,'{}'::jsonb))
  OR p_key IS NULL OR p_key !~ '^[A-Za-z0-9_.:-]{1,128}$'
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT * INTO a FROM mirv_agent.agents WHERE id=p_agent;
 IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 role_name:=mirv_dir.org_role(actor,a.org_id);
 IF role_name IS NULL OR role_name NOT IN ('owner','admin','editor') THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 SELECT archived_at INTO archived FROM mirv.organizations WHERE id=a.org_id;
 IF archived IS NOT NULL THEN RAISE EXCEPTION 'organization archived' USING ERRCODE='M0030'; END IF;
 IF a.archived_at IS NOT NULL OR a.revoked_at IS NOT NULL THEN RAISE EXCEPTION 'invalid lifecycle state' USING ERRCODE='M0014'; END IF;
 IF p_kind='update' THEN
  IF NOT coalesce((a.capabilities ? 'self_update_v1'),false) OR p_payload->>'os'<>a.os OR p_payload->>'arch'<>a.arch
   OR NOT EXISTS(SELECT 1 FROM mirv_agent.artifact_releases r WHERE r.version=p_payload->>'version' AND r.artifact=p_payload->>'artifact'
    AND r.os=p_payload->>'os' AND r.arch=p_payload->>'arch' AND encode(r.sha256,'hex')=p_payload->>'sha256' AND r.size_bytes=(p_payload->>'size')::bigint
    AND r.min_version=p_payload->>'min_version')
  THEN RAISE EXCEPTION 'invalid update request' USING ERRCODE='M0014'; END IF;
 END IF;
 fp:=sha256(convert_to(jsonb_build_array('agent.request.create',p_agent,p_kind,p_reason,coalesce(p_payload,'{}'::jsonb))::text,'UTF8'));
 SELECT * INTO prior FROM mirv_agent.agent_requests q WHERE q.actor_type='user' AND q.actor_id=actor AND q.request_key=p_key;
 IF FOUND THEN
  IF prior.operation<>'agent.request.create' OR prior.fingerprint<>fp THEN RAISE EXCEPTION 'request conflict' USING ERRCODE='23505'; END IF;
  RETURN prior.result;
 END IF;
 IF p_kind='update' AND EXISTS(SELECT 1 FROM mirv_agent.requests r WHERE r.org_id=a.org_id AND r.agent_id=a.id AND r.kind='update' AND r.state='running')
 THEN RAISE EXCEPTION 'update already running' USING ERRCODE='M0014'; END IF;
 IF (SELECT count(*) FROM mirv_agent.requests r WHERE r.org_id=a.org_id AND r.agent_id=a.id AND r.state IN ('pending','running'))>=50
 THEN RAISE EXCEPTION 'request limit' USING ERRCODE='M0014'; END IF;
 rid:=mirv_agent.new_request(a.org_id,a.id,p_kind,p_reason,coalesce(p_payload,'{}'::jsonb),actor,NULL,NULL,NULL);
 result:=mirv_agent.request_json(rid);
 INSERT INTO mirv_agent.agent_requests(actor_type,actor_id,org_id,operation,request_key,fingerprint,result)
 VALUES('user',actor,a.org_id,'agent.request.create',p_key,fp,result);
 PERFORM mirv_agent.record_audit(a.org_id,'user',actor,'agent.request.create','agent_request',rid,jsonb_build_object('agent_id',a.id,'kind',p_kind));
 RETURN result;
 END
$$;

CREATE OR REPLACE FUNCTION mirv_agent.artifact_for_update(p_digest bytea,p_request uuid,p_artifact text)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE a record; q mirv_agent.requests%ROWTYPE; r mirv_agent.artifact_releases%ROWTYPE; result jsonb;
 BEGIN
 SELECT * INTO a FROM mirv_agent.agent_auth(p_digest);
 IF NOT FOUND THEN RAISE EXCEPTION 'invalid credential' USING ERRCODE='M0031'; END IF;
 IF a.org_archived THEN RAISE EXCEPTION 'organization archived' USING ERRCODE='M0030'; END IF;
 IF p_request IS NULL OR p_artifact IS NULL OR p_artifact !~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$' THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 IF NOT mirv_agent.touch_limit('agent:artifact:'||encode(p_digest,'hex'),120,60) THEN RAISE EXCEPTION 'rate limited' USING ERRCODE='M0038'; END IF;
 SELECT * INTO q FROM mirv_agent.requests WHERE id=p_request AND org_id=a.org_id AND agent_id=a.agent_id AND kind='update';
 IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 IF q.state NOT IN ('pending','running') THEN RAISE EXCEPTION 'request unavailable' USING ERRCODE='M0015'; END IF;
 IF q.payload->>'artifact' IS DISTINCT FROM p_artifact THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 SELECT * INTO r FROM mirv_agent.artifact_releases WHERE version=q.payload->>'version' AND artifact=p_artifact;
 IF NOT FOUND OR r.os<>q.payload->>'os' OR r.arch<>q.payload->>'arch' OR encode(r.sha256,'hex')<>q.payload->>'sha256'
  OR r.size_bytes<>(q.payload->>'size')::bigint OR r.min_version<>q.payload->>'min_version'
 THEN RAISE EXCEPTION 'artifact unavailable' USING ERRCODE='M0014'; END IF;
 PERFORM mirv_agent.agent_touch(p_digest);
 result:=mirv_agent.artifact_release_json(r.version,r.artifact);
 RETURN result;
 END
$$;

ALTER TABLE mirv_agent.artifact_releases DROP COLUMN IF EXISTS key_id;
ALTER TABLE mirv_agent.artifact_releases DROP COLUMN IF EXISTS signature;
