-- Batch marker and row keys share the Inventory request tombstones.
CREATE FUNCTION mirv_inv.import_cards(p_token bytea,p_org uuid,p_key text,p_rows jsonb) RETURNS jsonb
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; fp bytea; prior mirv_inv.requests%ROWTYPE; marker text; row_key text; fields jsonb; result jsonb; idx integer:=0; last_id uuid;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL OR coalesce(mirv_dir.org_role(actor,p_org),'') NOT IN ('owner','admin','editor') THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_key IS NULL OR p_key !~ '^[A-Za-z0-9_.:-]{1,128}$' OR p_rows IS NULL OR jsonb_typeof(p_rows)<>'array' OR jsonb_array_length(p_rows) NOT BETWEEN 1 AND 1000 THEN RAISE EXCEPTION 'invalid import' USING ERRCODE='22023'; END IF;
 marker:='import:'||encode(sha256(convert_to(p_key,'UTF8')),'hex');
 fp:=sha256(convert_to(jsonb_build_array('import',p_org,p_rows)::text,'UTF8'));
 SELECT * INTO prior FROM mirv_inv.requests WHERE actor_id=actor AND request_key=marker;
 IF FOUND THEN
  IF prior.fingerprint<>fp THEN RAISE EXCEPTION 'request conflict' USING ERRCODE='23505'; END IF;
  IF NOT EXISTS(SELECT 1 FROM mirv_inv.assets WHERE id=prior.asset_id AND org_id=p_org) THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
  RETURN prior.result;
 END IF;
 FOR fields IN SELECT value FROM jsonb_array_elements(p_rows) LOOP
  idx:=idx+1;row_key:=marker||':'||idx;
  BEGIN
   result:=mirv_inv.write(p_token,p_org,NULL,'create',0,row_key,fields);
   last_id:=(result->>'id')::uuid;
  EXCEPTION WHEN OTHERS THEN
   RAISE USING ERRCODE=SQLSTATE,MESSAGE='invalid import row',DETAIL='row:'||(idx+1);
  END;
 END LOOP;
 result:=jsonb_build_object('count',idx);
 INSERT INTO mirv_inv.requests VALUES(actor,marker,fp,last_id,result);
 RETURN result;
 END
$$;
REVOKE ALL ON FUNCTION mirv_inv.import_cards(bytea,uuid,text,jsonb) FROM PUBLIC,mirv_runtime;
GRANT EXECUTE ON FUNCTION mirv_inv.import_cards(bytea,uuid,text,jsonb) TO mirv_runtime;
