-- TMS #381 / 0.5.6: Linux SMBIOS memory facts recovery and slot identity.
-- Published migrations 037-058 are intentionally not edited.

CREATE OR REPLACE FUNCTION mirv_agent.observation_identity(p_kind text,p_facts jsonb,p_identifiers jsonb) RETURNS text
 LANGUAGE plpgsql IMMUTABLE SET search_path=pg_catalog AS $$
 DECLARE candidate text; natural_key text; comp text; mac text; nv text; locator text; bank text;
 BEGIN
 IF p_kind='system' THEN RETURN 'system'; END IF;
 IF p_kind='component' AND coalesce(p_facts->>'component','')='memory_module' THEN
  locator:=mirv_agent.normalize_text_key(coalesce(p_facts->>'locator',''));
  bank:=mirv_agent.normalize_text_key(coalesce(p_facts->>'bank',''));
  IF locator<>'' OR bank<>'' THEN
   RETURN 'component:memory:'||md5(locator||'|'||bank);
  END IF;
 END IF;
 SELECT x.kind||':'||mirv_agent.normalize_identifier(x.kind,x.value) INTO candidate
 FROM jsonb_to_recordset(coalesce(p_identifiers,'[]'::jsonb)) AS x(kind text,value text,strength text)
 WHERE (x.strength='strong' OR x.kind='asset_tag') AND x.kind IN ('serial','asset_tag','uuid','edid_hash')
  AND mirv_agent.normalize_identifier(x.kind,x.value)<>''
 ORDER BY CASE x.kind WHEN 'serial' THEN 0 WHEN 'asset_tag' THEN 1 WHEN 'uuid' THEN 2 ELSE 3 END,
  x.kind,mirv_agent.normalize_identifier(x.kind,x.value) LIMIT 1;
 IF coalesce(candidate,'')<>'' THEN RETURN 'component:'||candidate; END IF;
 comp:=coalesce(p_facts->>'component','');
 IF comp='nic' THEN
  mac:=coalesce(nullif(mirv_agent.normalize_identifier('mac',coalesce(p_facts->>'permanent_mac','')),''),
   mirv_agent.normalize_identifier('mac',coalesce(p_facts->>'mac','')));
  IF mac<>'' THEN RETURN 'component:nat:nic:'||mac; END IF;
 END IF;
 nv:=concat_ws('|',comp,
  mirv_agent.normalize_text_key(coalesce(p_facts->>'locator','')),
  mirv_agent.normalize_text_key(coalesce(p_facts->>'socket','')),
  mirv_agent.normalize_text_key(coalesce(p_facts->>'bank','')),
  mirv_agent.normalize_text_key(coalesce(p_facts->>'name','')),
  mirv_agent.normalize_text_key(coalesce(p_facts->>'model','')),
  mirv_agent.normalize_text_key(coalesce(p_facts->>'part_number','')),
  mirv_agent.normalize_text_key(coalesce(p_facts->>'vendor','')),
  mirv_agent.normalize_text_key(coalesce(p_facts->>'manufacturer','')),
  mirv_agent.normalize_text_key(coalesce(p_facts->>'pci_id','')),
  mirv_agent.normalize_text_key(coalesce(p_facts->>'product_code','')),
  mirv_agent.normalize_text_key(coalesce(p_facts->>'connector','')),
  mirv_agent.normalize_text_key(coalesce(p_facts->>'edid_hash','')),
  coalesce(p_facts->>'vid',''),coalesce(p_facts->>'pid',''),
  coalesce(p_facts->>'size_bytes',''),
  mirv_agent.normalize_text_key(coalesce(p_facts->>'media_type','')),
  mirv_agent.normalize_text_key(coalesce(p_facts->>'interface','')),
  coalesce(p_facts->>'type',''));
 RETURN 'component:nat:'||md5(nv);
 END
$$;

UPDATE mirv_agent.observations o
SET identity_key=mirv_agent.observation_identity(o.entity_kind,o.facts,
 (SELECT coalesce(jsonb_agg(jsonb_build_object('kind',i.kind,'value',i.value_normalized,'strength',i.strength)
   ORDER BY i.kind,i.value_normalized),'[]'::jsonb)
  FROM mirv_agent.observation_identifiers i WHERE i.observation_id=o.id))
WHERE o.entity_kind='component' AND o.facts->>'component'='memory_module'
 AND o.identity_key<>mirv_agent.observation_identity(o.entity_kind,o.facts,
  (SELECT coalesce(jsonb_agg(jsonb_build_object('kind',i.kind,'value',i.value_normalized,'strength',i.strength)
    ORDER BY i.kind,i.value_normalized),'[]'::jsonb)
   FROM mirv_agent.observation_identifiers i WHERE i.observation_id=o.id));

CREATE OR REPLACE FUNCTION mirv_agent.merge_missing_memory_facts(p_org uuid,p_agent uuid,p_snapshot uuid,p_observations jsonb)
 RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE item record; merged jsonb;
 BEGIN
 IF p_org IS NULL OR p_snapshot IS NULL OR p_observations IS NULL OR jsonb_typeof(p_observations)<>'array' THEN
  RETURN;
 END IF;
 FOR item IN
  SELECT x.facts FROM jsonb_to_recordset(p_observations) AS x(kind text,facts jsonb,identifiers jsonb)
  WHERE x.kind='system' AND x.facts IS NOT NULL AND jsonb_typeof(x.facts)='object'
 LOOP
  SELECT jsonb_object_agg(e.key,e.value) INTO merged
  FROM jsonb_each(item.facts) e
  WHERE e.key IN ('memory_total_bytes','memory_modules')
   AND jsonb_typeof(e.value)='number';
  IF merged IS NULL THEN CONTINUE; END IF;
  UPDATE mirv_agent.observations o
  SET facts=o.facts || coalesce((
      SELECT jsonb_object_agg(m.key,m.value) FROM jsonb_each(merged) m
      WHERE NOT (o.facts ? m.key)),'{}'::jsonb),
      version=version+1,last_seen_at=clock_timestamp()
  WHERE o.org_id=p_org AND o.agent_id IS NOT DISTINCT FROM p_agent
   AND o.entity_kind='system' AND o.last_snapshot_id=p_snapshot
   AND EXISTS(SELECT 1 FROM jsonb_each(merged) m WHERE NOT (o.facts ? m.key));
 END LOOP;
 END
$$;

CREATE OR REPLACE FUNCTION mirv_agent.store_snapshot(p_org uuid,p_agent uuid,p_imported uuid,p_source text,p_sample uuid,p_collected timestamptz,p_agent_version text,p_collector_version text,p_content bytea,p_state_sha256 bytea,p_payload bytea,p_payload_bytes integer,p_uncompressed integer,p_summary jsonb,p_observations jsonb)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE existing mirv_agent.snapshots%ROWTYPE; latest mirv_agent.snapshots%ROWTYPE; receipt mirv_agent.agent_requests%ROWTYPE;
  sid uuid; days integer; result jsonb; now_ts timestamptz:=clock_timestamp();
 BEGIN
 IF p_org IS NULL OR p_source IS NULL OR p_source NOT IN ('agent','offline') OR p_sample IS NULL
  OR p_collected IS NULL OR p_agent_version IS NULL OR length(p_agent_version) NOT BETWEEN 1 AND 64
  OR length(coalesce(p_collector_version,''))>64 OR p_content IS NULL OR octet_length(p_content)<>32
  OR p_state_sha256 IS NULL OR octet_length(p_state_sha256)<>32
  OR p_payload IS NULL OR p_payload_bytes IS NULL OR p_payload_bytes NOT BETWEEN 1 AND 8388608 OR octet_length(p_payload)<>p_payload_bytes
  OR p_uncompressed IS NULL OR p_uncompressed NOT BETWEEN 1 AND 4194304
  OR p_summary IS NULL OR jsonb_typeof(p_summary)<>'object' OR p_observations IS NULL OR jsonb_typeof(p_observations)<>'array'
 THEN RAISE EXCEPTION 'invalid snapshot' USING ERRCODE='22023'; END IF;
 IF NOT EXISTS(SELECT 1 FROM mirv.organizations WHERE id=p_org AND archived_at IS NULL) THEN RAISE EXCEPTION 'invalid organization' USING ERRCODE='22023'; END IF;
 IF p_source='agent' AND (p_agent IS NULL OR p_imported IS NOT NULL) THEN RAISE EXCEPTION 'invalid snapshot' USING ERRCODE='22023'; END IF;
 IF p_source='offline' AND (p_agent IS NOT NULL OR p_imported IS NULL) THEN RAISE EXCEPTION 'invalid snapshot' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT * INTO existing FROM mirv_agent.snapshots WHERE org_id=p_org AND sample_id=p_sample FOR UPDATE;
 IF FOUND THEN
  IF existing.content_sha256<>p_content THEN RAISE EXCEPTION 'snapshot conflict' USING ERRCODE='M0034'; END IF;
  PERFORM mirv_agent.merge_missing_memory_facts(p_org,p_agent,existing.id,p_observations);
  RETURN jsonb_build_object('sample_id',p_sample,'status','duplicate','snapshot_id',existing.id,'received_at',existing.received_at,'changed',false);
 END IF;
 IF p_source='agent' THEN
  SELECT * INTO receipt FROM mirv_agent.agent_requests q
   WHERE q.actor_type='agent' AND q.org_id=p_org AND q.operation='agent.snapshot' AND q.request_key=p_sample::text
   ORDER BY q.created_at,q.actor_id LIMIT 1;
  IF FOUND THEN
   IF receipt.fingerprint<>p_content THEN RAISE EXCEPTION 'snapshot conflict' USING ERRCODE='M0034'; END IF;
   PERFORM mirv_agent.merge_missing_memory_facts(p_org,p_agent,(receipt.result->>'snapshot_id')::uuid,p_observations);
   RETURN jsonb_build_object('sample_id',p_sample,'status','duplicate','snapshot_id',receipt.result->'snapshot_id',
    'received_at',receipt.result->'received_at','changed',false);
  END IF;
  SELECT * INTO latest FROM mirv_agent.snapshots
   WHERE org_id=p_org AND agent_id=p_agent
   ORDER BY received_at DESC,id DESC LIMIT 1;
  IF FOUND AND latest.state_sha256=p_state_sha256 THEN
   UPDATE mirv_agent.agents SET last_inventory_at=now_ts WHERE org_id=p_org AND id=p_agent;
   PERFORM mirv_agent.merge_missing_memory_facts(p_org,p_agent,latest.id,p_observations);
   INSERT INTO mirv_agent.agent_requests(actor_type,actor_id,org_id,operation,request_key,fingerprint,result)
   VALUES('agent',p_agent,p_org,'agent.snapshot',p_sample::text,p_content,
    jsonb_build_object('snapshot_id',latest.id,'received_at',now_ts,'collected_at',p_collected,'bytes',p_uncompressed));
   RETURN jsonb_build_object('sample_id',p_sample,'status','accepted','snapshot_id',latest.id,'received_at',now_ts,'changed',false);
  END IF;
 END IF;
 SELECT retention_days INTO days FROM mirv_agent.agent_policies WHERE org_id=p_org;
 days:=coalesce(days,365);
 INSERT INTO mirv_agent.snapshots(org_id,agent_id,source,sample_id,content_sha256,state_sha256,payload,payload_bytes,uncompressed_bytes,collected_at,agent_version,collector_version,warnings,errors,summary,imported_by,retention_until)
 VALUES(p_org,p_agent,p_source,p_sample,p_content,p_state_sha256,p_payload,p_payload_bytes,p_uncompressed,p_collected,p_agent_version,coalesce(p_collector_version,''),
  coalesce(p_summary->'warnings','[]'::jsonb),coalesce(p_summary->'errors','[]'::jsonb),p_summary,p_imported,clock_timestamp()+make_interval(days=>days))
 RETURNING id INTO sid;
 IF p_agent IS NOT NULL THEN
  UPDATE mirv_agent.agents SET last_inventory_at=clock_timestamp() WHERE org_id=p_org AND id=p_agent;
 END IF;
 PERFORM mirv_agent.process_observations(p_org,p_agent,sid,p_observations);
 PERFORM mirv_agent.apply_auto_create(p_org,sid,p_agent,p_imported,p_source,p_sample);
 result:=jsonb_build_object('sample_id',p_sample,'status','accepted','snapshot_id',sid,'received_at',clock_timestamp(),'changed',true);
 PERFORM mirv_agent.record_event(p_org,p_agent,CASE WHEN p_source='agent' THEN 'agent' ELSE 'user' END,coalesce(p_agent,p_imported),'snapshot.received','agent_snapshot',sid,
  jsonb_build_object('sample_id',p_sample,'bytes',p_uncompressed,'sha256',encode(p_content,'hex'),'observations',jsonb_array_length(p_observations)));
 RETURN result;
 END
$$;

CREATE OR REPLACE FUNCTION mirv_agent.process_observations(p_org uuid,p_agent uuid,p_snapshot uuid,p_observations jsonb) RETURNS void
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE smbios_unavailable boolean:=false; prev_snapshot uuid; prev_modules jsonb; prev_modules_count jsonb;
  augmented jsonb; cleaned jsonb; rr record;
 BEGIN
 IF p_observations IS NULL OR jsonb_typeof(p_observations)<>'array' THEN
  PERFORM mirv_agent.process_observations_base(p_org,p_agent,p_snapshot,p_observations);
  RETURN;
 END IF;
 IF p_agent IS NOT NULL THEN
  SELECT EXISTS(
   SELECT 1 FROM mirv_agent.snapshots s
   WHERE s.id=p_snapshot AND s.org_id=p_org
    AND EXISTS(SELECT 1 FROM jsonb_array_elements(coalesce(s.summary->'warnings','[]'::jsonb)) w
      WHERE coalesce(w->>'code','')='collector.smbios_unavailable')
  ) INTO smbios_unavailable;
 END IF;
 augmented:=p_observations;
 IF smbios_unavailable THEN
  SELECT id INTO prev_snapshot FROM mirv_agent.snapshots
   WHERE org_id=p_org AND agent_id=p_agent AND id<>p_snapshot
   ORDER BY received_at DESC,id DESC LIMIT 1;
  IF prev_snapshot IS NOT NULL THEN
   SELECT facts->'memory_modules' INTO prev_modules_count
   FROM mirv_agent.observations
   WHERE org_id=p_org AND agent_id=p_agent AND entity_kind='system' AND last_snapshot_id=prev_snapshot
   ORDER BY first_seen_at DESC,id DESC LIMIT 1;
   SELECT coalesce(jsonb_agg(jsonb_build_object(
     'kind','component','facts',o.facts,
     'identifiers',(SELECT coalesce(jsonb_agg(jsonb_build_object(
       'kind',i.kind,'value',i.value_normalized,'strength',i.strength,'source_key',i.source_key)
       ORDER BY i.kind,i.value_normalized),'[]'::jsonb)
      FROM mirv_agent.observation_identifiers i WHERE i.observation_id=o.id)
   ) ORDER BY o.id),'[]'::jsonb) INTO prev_modules
   FROM mirv_agent.observations o
   WHERE o.org_id=p_org AND o.agent_id=p_agent AND o.entity_kind='component'
    AND o.last_snapshot_id=prev_snapshot AND o.facts->>'component'='memory_module'
    AND NOT EXISTS(SELECT 1 FROM jsonb_array_elements(p_observations) e
      WHERE coalesce(e->>'kind','')='component'
       AND mirv_agent.observation_identity('component',e->'facts',coalesce(e->'identifiers','[]'::jsonb))=o.identity_key);
   IF jsonb_array_length(prev_modules)>0 THEN
    SELECT coalesce(jsonb_agg(
      CASE WHEN coalesce(item->>'kind','')='system' AND prev_modules_count IS NOT NULL
        THEN jsonb_set(item,'{facts,memory_modules}',prev_modules_count,true)
        ELSE item END ORDER BY ord),'[]'::jsonb)
     INTO augmented
     FROM jsonb_array_elements(augmented) WITH ORDINALITY AS e(item,ord);
    augmented:=augmented||prev_modules;
   END IF;
  END IF;
 END IF;
 SELECT coalesce(jsonb_agg(
  CASE WHEN jsonb_typeof(item)='object' AND jsonb_typeof(item->'identifiers')<>'array'
   THEN jsonb_set(item,'{identifiers}','[]'::jsonb,true)
   ELSE item END ORDER BY ord),'[]'::jsonb)
 INTO cleaned
 FROM jsonb_array_elements(augmented) WITH ORDINALITY AS e(item,ord);
 PERFORM mirv_agent.process_observations_base(p_org,p_agent,p_snapshot,cleaned);
 FOR rr IN SELECT o.id FROM mirv_agent.observations o
  WHERE o.org_id=p_org AND o.agent_id IS NOT DISTINCT FROM p_agent
   AND o.last_snapshot_id=p_snapshot AND o.entity_kind='system' LOOP
  PERFORM mirv_agent.reconcile_system(p_org,rr.id);
 END LOOP;
 END
$$;

REVOKE ALL ON FUNCTION mirv_agent.merge_missing_memory_facts(uuid,uuid,uuid,jsonb) FROM PUBLIC;
