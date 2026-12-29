-- TMS #352: keyless pending enrollment with administrator approval,
-- package key metadata lookup and defensive normalization of observation
-- identifiers (v0.5.1 rejected valid snapshots containing null identifiers).
CREATE TABLE mirv_agent.enrollments (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 identity_digest bytea NOT NULL UNIQUE CHECK(octet_length(identity_digest)=32),
 public_key bytea NOT NULL CHECK(octet_length(public_key)=32),
 hostname text NOT NULL CHECK(length(btrim(hostname)) BETWEEN 1 AND 255 AND hostname !~ '[[:cntrl:]]'),
 os text NOT NULL CHECK(length(btrim(os)) BETWEEN 1 AND 128 AND os !~ '[[:cntrl:]]'),
 arch text NOT NULL CHECK(arch ~ '^[a-z0-9_.-]{1,64}$'),
 agent_version text NOT NULL CHECK(length(agent_version) BETWEEN 1 AND 64),
 capabilities jsonb NOT NULL CHECK(jsonb_typeof(capabilities)='array' AND jsonb_array_length(capabilities)<=32),
 status text NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected')),
 org_id uuid,
 agent_id uuid,
 decided_by uuid REFERENCES mirv.users(id),
 decided_at timestamptz,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 last_request_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 CHECK((status='pending' AND org_id IS NULL AND agent_id IS NULL AND decided_at IS NULL)
  OR (status='approved' AND org_id IS NOT NULL AND agent_id IS NOT NULL AND decided_at IS NOT NULL)
  OR (status='rejected' AND org_id IS NULL AND agent_id IS NULL AND decided_at IS NOT NULL))
);
CREATE INDEX enrollments_pending ON mirv_agent.enrollments(status,created_at DESC,id);
CREATE INDEX enrollments_pending_activity ON mirv_agent.enrollments(last_request_at) WHERE status='pending';
ALTER TABLE mirv_agent.enrollments ENABLE ROW LEVEL SECURITY;
ALTER TABLE mirv_agent.enrollments FORCE ROW LEVEL SECURITY;
CREATE POLICY enrollments_deny ON mirv_agent.enrollments USING(false) WITH CHECK(false);
REVOKE ALL ON TABLE mirv_agent.enrollments FROM PUBLIC,mirv_runtime;

CREATE TABLE mirv_agent.enroll_challenges (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 identity_digest bytea NOT NULL CHECK(octet_length(identity_digest)=32),
 challenge_digest bytea NOT NULL UNIQUE CHECK(octet_length(challenge_digest)=32),
 origin text NOT NULL CHECK(length(origin) BETWEEN 1 AND 512 AND origin !~ '[[:cntrl:]]'),
 expires_at timestamptz NOT NULL,
 used_at timestamptz,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 CHECK(expires_at>created_at)
);
CREATE INDEX enroll_challenges_cleanup ON mirv_agent.enroll_challenges(expires_at,used_at);
ALTER TABLE mirv_agent.enroll_challenges ENABLE ROW LEVEL SECURITY;
ALTER TABLE mirv_agent.enroll_challenges FORCE ROW LEVEL SECURITY;
CREATE POLICY enroll_challenges_deny ON mirv_agent.enroll_challenges USING(false) WITH CHECK(false);
REVOKE ALL ON TABLE mirv_agent.enroll_challenges FROM PUBLIC,mirv_runtime;

CREATE FUNCTION mirv_agent.enroll_cleanup(p_now timestamptz DEFAULT clock_timestamp()) RETURNS jsonb
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE pending_deleted integer:=0; challenges_deleted integer:=0;
 BEGIN
 IF p_now IS NULL THEN RAISE EXCEPTION 'invalid time' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(736420111);
 WITH gone AS (
  DELETE FROM mirv_agent.enrollments WHERE ctid IN (
   SELECT ctid FROM mirv_agent.enrollments
   WHERE status='pending' AND last_request_at < p_now - interval '24 hours'
   ORDER BY last_request_at,id LIMIT 1000)
  RETURNING 1)
 SELECT count(*) INTO pending_deleted FROM gone;
 WITH gone AS (
  DELETE FROM mirv_agent.enroll_challenges WHERE ctid IN (
   SELECT ctid FROM mirv_agent.enroll_challenges
   WHERE expires_at < p_now - interval '1 hour'
    OR (used_at IS NOT NULL AND used_at < p_now - interval '1 hour')
   ORDER BY expires_at,id LIMIT 1000)
  RETURNING 1)
 SELECT count(*) INTO challenges_deleted FROM gone;
 RETURN jsonb_build_object('pending_deleted',pending_deleted,'challenges_deleted',challenges_deleted);
 END
$$;

CREATE FUNCTION mirv_agent.enroll_challenge_create(p_ip text,p_identity_digest bytea,p_challenge_digest bytea,p_origin text,p_ttl_seconds integer) RETURNS timestamptz
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE expires timestamptz; now_ts timestamptz:=clock_timestamp();
 BEGIN
 IF p_ip IS NULL OR length(p_ip) NOT BETWEEN 1 AND 128
  OR p_identity_digest IS NULL OR octet_length(p_identity_digest)<>32
  OR p_challenge_digest IS NULL OR octet_length(p_challenge_digest)<>32
  OR p_origin IS NULL OR length(p_origin) NOT BETWEEN 1 AND 512 OR p_origin ~ '[[:cntrl:]]'
  OR p_ttl_seconds IS NULL OR p_ttl_seconds NOT BETWEEN 1 AND 600 THEN
  RAISE EXCEPTION 'invalid input' USING ERRCODE='22023';
 END IF;
 PERFORM mirv_agent.enroll_cleanup(now_ts);
 IF EXISTS(SELECT 1 FROM mirv_agent.enrollments WHERE identity_digest=p_identity_digest) THEN
  IF NOT mirv_agent.touch_limit('enroll:challenge:identity:'||encode(p_identity_digest,'hex'),240,900) THEN
   RAISE EXCEPTION 'rate limited' USING ERRCODE='M0038';
  END IF;
 ELSE
  IF NOT mirv_agent.touch_limit('enroll:challenge:ip:'||p_ip,60,900) THEN
   RAISE EXCEPTION 'rate limited' USING ERRCODE='M0038';
  END IF;
  IF NOT mirv_agent.touch_limit('enroll:challenge:identity:'||encode(p_identity_digest,'hex'),30,900) THEN
   RAISE EXCEPTION 'rate limited' USING ERRCODE='M0038';
  END IF;
 END IF;
 expires:=now_ts + make_interval(secs=>p_ttl_seconds);
 INSERT INTO mirv_agent.enroll_challenges(identity_digest,challenge_digest,origin,expires_at,created_at)
 VALUES(p_identity_digest,p_challenge_digest,p_origin,expires,now_ts);
 RETURN expires;
 END
$$;

CREATE FUNCTION mirv_agent.enroll_keyless_limit(p_ip text,p_identity_digest bytea) RETURNS boolean
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 BEGIN
 IF p_ip IS NULL OR length(p_ip) NOT BETWEEN 1 AND 128 OR p_identity_digest IS NULL OR octet_length(p_identity_digest)<>32 THEN
  RAISE EXCEPTION 'invalid input' USING ERRCODE='22023';
 END IF;
 IF EXISTS(SELECT 1 FROM mirv_agent.enrollments WHERE identity_digest=p_identity_digest) THEN
  RETURN mirv_agent.touch_limit('enroll:identity:'||encode(p_identity_digest,'hex'),240,900);
 END IF;
 IF NOT mirv_agent.touch_limit('enroll:ip:'||p_ip,60,900) THEN RETURN false; END IF;
 RETURN mirv_agent.touch_limit('enroll:identity:'||encode(p_identity_digest,'hex'),30,900);
 END
$$;

CREATE FUNCTION mirv_agent.enroll_keyless(p_digest bytea,p_public bytea,p_hostname text,p_os text,p_arch text,p_agent_version text,p_capabilities jsonb,p_credential_digest bytea,p_challenge_digest bytea,p_origin text)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE e mirv_agent.enrollments%ROWTYPE; aid uuid; cid uuid; rev integer; sched jsonb;
  now_ts timestamptz:=clock_timestamp(); archived timestamptz; ag mirv_agent.agents%ROWTYPE;
  ch mirv_agent.enroll_challenges%ROWTYPE; pending_count integer;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 IF p_digest IS NULL OR octet_length(p_digest)<>32 OR p_public IS NULL OR octet_length(p_public)<>32
  OR p_digest<>sha256(p_public) OR p_credential_digest IS NULL OR octet_length(p_credential_digest)<>32
  OR p_challenge_digest IS NULL OR octet_length(p_challenge_digest)<>32
  OR p_origin IS NULL OR length(p_origin) NOT BETWEEN 1 AND 512 OR p_origin ~ '[[:cntrl:]]'
  OR p_hostname IS NULL OR length(btrim(p_hostname)) NOT BETWEEN 1 AND 255 OR p_hostname ~ '[[:cntrl:]]'
  OR p_os IS NULL OR length(btrim(p_os)) NOT BETWEEN 1 AND 128 OR p_os ~ '[[:cntrl:]]'
  OR p_arch IS NULL OR p_arch !~ '^[a-z0-9_.-]{1,64}$'
  OR p_agent_version IS NULL OR length(p_agent_version) NOT BETWEEN 1 AND 64
  OR p_capabilities IS NULL OR jsonb_typeof(p_capabilities)<>'array' OR jsonb_array_length(p_capabilities)>32
  OR EXISTS(SELECT 1 FROM jsonb_array_elements(p_capabilities) c WHERE jsonb_typeof(c)<>'string' OR length(c #>> '{}') NOT BETWEEN 1 AND 64)
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 PERFORM mirv_agent.enroll_cleanup(now_ts);
 SELECT * INTO ch FROM mirv_agent.enroll_challenges
  WHERE challenge_digest=p_challenge_digest AND identity_digest=p_digest AND origin=p_origin FOR UPDATE;
 IF NOT FOUND OR ch.used_at IS NOT NULL OR ch.expires_at<=now_ts THEN
  RAISE EXCEPTION 'invalid enrollment challenge' USING ERRCODE='M0042';
 END IF;
 UPDATE mirv_agent.enroll_challenges SET used_at=now_ts WHERE id=ch.id;
 SELECT * INTO e FROM mirv_agent.enrollments WHERE identity_digest=p_digest FOR UPDATE;
 IF NOT FOUND THEN
  SELECT count(*) INTO pending_count FROM mirv_agent.enrollments WHERE status='pending';
  IF pending_count>=500 THEN RAISE EXCEPTION 'rate limited' USING ERRCODE='M0038'; END IF;
  INSERT INTO mirv_agent.enrollments(identity_digest,public_key,hostname,os,arch,agent_version,capabilities)
  VALUES(p_digest,p_public,btrim(p_hostname),btrim(p_os),p_arch,p_agent_version,p_capabilities)
  RETURNING * INTO e;
  RETURN jsonb_build_object('status','pending');
 END IF;
 IF e.status='pending' THEN
  UPDATE mirv_agent.enrollments SET hostname=btrim(p_hostname),os=btrim(p_os),arch=p_arch,
   agent_version=p_agent_version,capabilities=p_capabilities,last_request_at=now_ts,updated_at=now_ts
  WHERE id=e.id;
  RETURN jsonb_build_object('status','pending');
 ELSIF e.status='rejected' THEN
  RETURN jsonb_build_object('status','rejected');
 END IF;
 UPDATE mirv_agent.enrollments SET last_request_at=now_ts WHERE id=e.id;
 IF e.public_key<>p_public THEN RAISE EXCEPTION 'invalid credential' USING ERRCODE='M0031'; END IF;
 SELECT archived_at INTO archived FROM mirv.organizations WHERE id=e.org_id;
 IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 IF archived IS NOT NULL THEN RAISE EXCEPTION 'organization archived' USING ERRCODE='M0030'; END IF;
 SELECT * INTO ag FROM mirv_agent.agents WHERE id=e.agent_id AND org_id=e.org_id FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 IF ag.archived_at IS NOT NULL OR ag.revoked_at IS NOT NULL THEN RAISE EXCEPTION 'invalid lifecycle state' USING ERRCODE='M0014'; END IF;
 UPDATE mirv_agent.agent_credentials SET state='revoked',revoked_at=coalesce(revoked_at,now_ts)
 WHERE org_id=e.org_id AND agent_id=e.agent_id AND state<>'revoked';
 INSERT INTO mirv_agent.agent_credentials(org_id,agent_id,digest,state)
 VALUES(e.org_id,e.agent_id,p_credential_digest,'active') RETURNING id INTO cid;
 UPDATE mirv_agent.agents SET hostname=btrim(p_hostname),os=btrim(p_os),arch=p_arch,
  agent_version=p_agent_version,capabilities=p_capabilities,updated_at=now_ts
 WHERE id=e.agent_id AND org_id=e.org_id RETURNING config_revision INTO rev;
 sched:=mirv_agent.effective_schedule(e.agent_id);
 RETURN jsonb_build_object('status','approved','agent_id',e.agent_id,'org_id',e.org_id,
  'credential_id',cid,'config_revision',rev,'server_time',now_ts,'schedule',sched,
  'limits',jsonb_build_object('poll_seconds',60,'snapshot_bytes',4194304,'result_bytes',65536),
  'capabilities',p_capabilities);
 END
$$;

CREATE FUNCTION mirv_agent.enrollments_list(p_token bytea,p_offset integer)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; inst boolean;
 BEGIN
 SELECT id,instance_admin INTO actor,inst FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_offset IS NULL OR p_offset NOT BETWEEN 0 AND 100000 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 IF NOT coalesce(inst,false) AND NOT EXISTS(SELECT 1 FROM mirv.memberships m WHERE m.user_id=actor AND m.role IN ('owner','admin')) THEN
  RAISE EXCEPTION 'forbidden' USING ERRCODE='42501';
 END IF;
 PERFORM mirv_agent.enroll_cleanup(clock_timestamp());
 RETURN (SELECT coalesce(jsonb_agg(jsonb_build_object(
  'id',e.id,'hostname',e.hostname,'os',e.os,'arch',e.arch,'agent_version',e.agent_version,
  'capabilities',e.capabilities,'identity_fingerprint',encode(e.identity_digest,'hex'),
  'status',e.status,'created_at',e.created_at,'updated_at',e.updated_at,'last_request_at',e.last_request_at)
  ORDER BY e.created_at DESC,e.id),'[]'::jsonb)
  FROM (SELECT * FROM mirv_agent.enrollments WHERE status='pending'
   ORDER BY created_at DESC,id LIMIT 100 OFFSET p_offset) e);
 END
$$;

CREATE FUNCTION mirv_agent.enrollment_approve(p_token bytea,p_id uuid,p_org uuid,p_key text)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; inst boolean; role_name text; e mirv_agent.enrollments%ROWTYPE; e2 mirv_agent.enrollments%ROWTYPE;
  aid uuid; fp bytea; prior mirv_agent.agent_requests%ROWTYPE; result jsonb; archived timestamptz; now_ts timestamptz:=clock_timestamp();
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id,instance_admin INTO actor,inst FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_id IS NULL OR p_org IS NULL OR p_key IS NULL OR p_key !~ '^[A-Za-z0-9_.:-]{1,128}$' THEN
  RAISE EXCEPTION 'invalid input' USING ERRCODE='22023';
 END IF;
 role_name:=mirv_dir.org_role(actor,p_org);
 IF NOT coalesce(inst,false) AND coalesce(role_name,'') NOT IN ('owner','admin') THEN
  RAISE EXCEPTION 'forbidden' USING ERRCODE='42501';
 END IF;
 SELECT archived_at INTO archived FROM mirv.organizations WHERE id=p_org;
 IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 IF archived IS NOT NULL THEN RAISE EXCEPTION 'organization archived' USING ERRCODE='M0030'; END IF;
 fp:=sha256(convert_to(jsonb_build_array('agent.enrollment.approve',p_id,p_org)::text,'UTF8'));
 SELECT * INTO prior FROM mirv_agent.agent_requests q WHERE q.actor_type='user' AND q.actor_id=actor AND q.request_key=p_key;
 IF FOUND THEN
  IF prior.operation<>'agent.enrollment.approve' OR prior.fingerprint<>fp THEN RAISE EXCEPTION 'request conflict' USING ERRCODE='23505'; END IF;
  RETURN prior.result;
 END IF;
 SELECT * INTO e FROM mirv_agent.enrollments WHERE id=p_id FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 IF e.status<>'pending' THEN RAISE EXCEPTION 'invalid lifecycle state' USING ERRCODE='M0014'; END IF;
 INSERT INTO mirv_agent.agents(org_id,hostname,os,arch,agent_version,capabilities)
 VALUES(p_org,e.hostname,e.os,e.arch,e.agent_version,e.capabilities) RETURNING id INTO aid;
 PERFORM mirv_agent.new_request(p_org,aid,'inventory','enroll','{}'::jsonb,NULL,NULL,NULL,NULL);
 UPDATE mirv_agent.enrollments SET status='approved',org_id=p_org,agent_id=aid,decided_by=actor,
  decided_at=now_ts,updated_at=now_ts WHERE id=p_id RETURNING * INTO e2;
 result:=jsonb_build_object('id',p_id,'status','approved','org_id',p_org,'agent_id',aid,'hostname',e2.hostname);
 INSERT INTO mirv_agent.agent_requests(actor_type,actor_id,org_id,operation,request_key,fingerprint,result)
 VALUES('user',actor,p_org,'agent.enrollment.approve',p_key,fp,result);
 PERFORM mirv_agent.record_event(p_org,aid,'user',actor,'agent.enrolled','agent',aid,
  jsonb_build_object('hostname',e2.hostname,'os',e2.os,'arch',e2.arch,'mode','keyless'));
 PERFORM mirv_agent.record_audit(p_org,'user',actor,'agent.enrollment.approve','agent_enrollment',p_id,
  jsonb_build_object('agent_id',aid,'hostname',e2.hostname,'os',e2.os,'arch',e2.arch));
 PERFORM mirv_agent.record_audit(p_org,'user',actor,'agent.enrolled','agent',aid,
  jsonb_build_object('hostname',e2.hostname,'os',e2.os,'arch',e2.arch,'mode','keyless'));
 RETURN result;
 END
$$;

CREATE FUNCTION mirv_agent.enrollment_reject(p_token bytea,p_id uuid,p_key text)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; inst boolean; e mirv_agent.enrollments%ROWTYPE; fp bytea;
  prior mirv_agent.agent_requests%ROWTYPE; result jsonb; now_ts timestamptz:=clock_timestamp();
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id,instance_admin INTO actor,inst FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_id IS NULL OR p_key IS NULL OR p_key !~ '^[A-Za-z0-9_.:-]{1,128}$' THEN
  RAISE EXCEPTION 'invalid input' USING ERRCODE='22023';
 END IF;
 IF NOT coalesce(inst,false) AND NOT EXISTS(SELECT 1 FROM mirv.memberships m WHERE m.user_id=actor AND m.role IN ('owner','admin')) THEN
  RAISE EXCEPTION 'forbidden' USING ERRCODE='42501';
 END IF;
 fp:=sha256(convert_to(jsonb_build_array('agent.enrollment.reject',p_id)::text,'UTF8'));
 SELECT * INTO prior FROM mirv_agent.agent_requests q WHERE q.actor_type='user' AND q.actor_id=actor AND q.request_key=p_key;
 IF FOUND THEN
  IF prior.operation<>'agent.enrollment.reject' OR prior.fingerprint<>fp THEN RAISE EXCEPTION 'request conflict' USING ERRCODE='23505'; END IF;
  RETURN prior.result;
 END IF;
 SELECT * INTO e FROM mirv_agent.enrollments WHERE id=p_id FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 IF e.status<>'pending' THEN RAISE EXCEPTION 'invalid lifecycle state' USING ERRCODE='M0014'; END IF;
 UPDATE mirv_agent.enrollments SET status='rejected',decided_by=actor,decided_at=now_ts,updated_at=now_ts WHERE id=p_id;
 result:=jsonb_build_object('id',p_id,'status','rejected','hostname',e.hostname);
 INSERT INTO mirv_agent.agent_requests(actor_type,actor_id,org_id,operation,request_key,fingerprint,result)
 VALUES('user',actor,NULL,'agent.enrollment.reject',p_key,fp,result);
 PERFORM mirv_agent.record_audit(NULL,'user',actor,'agent.enrollment.reject','agent_enrollment',p_id,
  jsonb_build_object('hostname',e.hostname,'os',e.os,'arch',e.arch));
 RETURN result;
 END
$$;

CREATE FUNCTION mirv_agent.registration_key_package(p_token bytea,p_digest bytea,p_org uuid) RETURNS jsonb
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; inst boolean; k mirv_agent.registration_keys%ROWTYPE; role_name text;
  now_ts timestamptz:=clock_timestamp(); target_org uuid; archived timestamptz;
 BEGIN
 SELECT id,instance_admin INTO actor,inst FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_digest IS NULL OR octet_length(p_digest)<>32 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT * INTO k FROM mirv_agent.registration_keys WHERE digest=p_digest;
 IF NOT FOUND OR k.revoked_at IS NOT NULL OR (k.expires_at IS NOT NULL AND k.expires_at<=now_ts)
  OR (k.max_uses IS NOT NULL AND k.used_count>=k.max_uses) THEN
  RAISE EXCEPTION 'invalid registration key' USING ERRCODE='M0036';
 END IF;
 IF k.key_kind='instance' THEN
  IF NOT coalesce(inst,false) THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
  target_org:=k.org_id;
  IF p_org IS NOT NULL THEN
   IF target_org IS NOT NULL AND target_org<>p_org THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
   target_org:=coalesce(target_org,p_org);
  END IF;
 ELSE
  role_name:=mirv_dir.org_role(actor,k.org_id);
  IF NOT coalesce(inst,false) AND coalesce(role_name,'') NOT IN ('owner','admin') THEN
   RAISE EXCEPTION 'forbidden' USING ERRCODE='42501';
  END IF;
  IF p_org IS NOT NULL AND p_org<>k.org_id THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
  target_org:=k.org_id;
 END IF;
 IF target_org IS NOT NULL THEN
  SELECT archived_at INTO archived FROM mirv.organizations WHERE id=target_org;
  IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
  IF archived IS NOT NULL THEN RAISE EXCEPTION 'organization archived' USING ERRCODE='M0030'; END IF;
 END IF;
 RETURN jsonb_build_object('id',k.id,'scope',k.key_kind,'org_id',target_org,'label',k.label,
  'binding_department_id',k.binding_department_id,'binding_location_id',k.binding_location_id);
 END
$$;

CREATE OR REPLACE FUNCTION mirv_agent.process_observations(p_org uuid,p_agent uuid,p_snapshot uuid,p_observations jsonb) RETURNS void
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE cleaned jsonb; rr record;
 BEGIN
 IF p_observations IS NULL OR jsonb_typeof(p_observations)<>'array' THEN
  PERFORM mirv_agent.process_observations_base(p_org,p_agent,p_snapshot,p_observations);
  RETURN;
 END IF;
 SELECT coalesce(jsonb_agg(
  CASE WHEN jsonb_typeof(item)='object' AND jsonb_typeof(item->'identifiers')<>'array'
   THEN jsonb_set(item,'{identifiers}','[]'::jsonb,true)
   ELSE item END ORDER BY ord),'[]'::jsonb)
 INTO cleaned
 FROM jsonb_array_elements(p_observations) WITH ORDINALITY AS e(item,ord);
 PERFORM mirv_agent.process_observations_base(p_org,p_agent,p_snapshot,cleaned);
 FOR rr IN SELECT o.id FROM mirv_agent.observations o
  WHERE o.org_id=p_org AND o.agent_id IS NOT DISTINCT FROM p_agent
   AND o.last_snapshot_id=p_snapshot AND o.entity_kind='system' LOOP
  PERFORM mirv_agent.reconcile_system(p_org,rr.id);
 END LOOP;
 END
$$;

REVOKE ALL ON FUNCTION mirv_agent.enroll_cleanup(timestamptz),
 mirv_agent.enroll_challenge_create(text,bytea,bytea,text,integer),
 mirv_agent.enroll_keyless_limit(text,bytea),
 mirv_agent.enroll_keyless(bytea,bytea,text,text,text,text,jsonb,bytea,bytea,text),
 mirv_agent.enrollments_list(bytea,integer),mirv_agent.enrollment_approve(bytea,uuid,uuid,text),
 mirv_agent.enrollment_reject(bytea,uuid,text),mirv_agent.registration_key_package(bytea,bytea,uuid),
 mirv_agent.process_observations(uuid,uuid,uuid,jsonb) FROM PUBLIC,mirv_runtime;
GRANT EXECUTE ON FUNCTION mirv_agent.enroll_cleanup(timestamptz),
 mirv_agent.enroll_challenge_create(text,bytea,bytea,text,integer),
 mirv_agent.enroll_keyless_limit(text,bytea),
 mirv_agent.enroll_keyless(bytea,bytea,text,text,text,text,jsonb,bytea,bytea,text),
 mirv_agent.enrollments_list(bytea,integer),mirv_agent.enrollment_approve(bytea,uuid,uuid,text),
 mirv_agent.enrollment_reject(bytea,uuid,text),mirv_agent.registration_key_package(bytea,bytea,uuid) TO mirv_runtime;
