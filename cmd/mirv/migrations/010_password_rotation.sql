-- Password rotation is serialized with account disable and session issuance.
-- The runtime verifies Argon2id, then the database compares the verified hash
-- under a lock. A login that raced a password change cannot mint a session.
CREATE FUNCTION mirv_auth.create_verified_session(p_user uuid,p_token bytea,p_verified text)
 RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 IF NOT EXISTS(SELECT 1 FROM mirv.users u JOIN mirv_auth.credentials c ON c.user_id=u.id
 WHERE u.id=p_user AND NOT u.disabled AND c.password_hash=p_verified) THEN RETURN false; END IF;
 DELETE FROM mirv_auth.sessions WHERE expires_at<=now();
 INSERT INTO mirv_auth.sessions(token_hash,user_id,expires_at) VALUES(p_token,p_user,now()+interval '12 hours');
 RETURN true;
 END
$$;
REVOKE ALL ON FUNCTION mirv_auth.create_session(uuid,bytea) FROM mirv_runtime;
REVOKE ALL ON FUNCTION mirv_auth.create_verified_session(uuid,bytea,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mirv_auth.create_verified_session(uuid,bytea,text) TO mirv_runtime;

CREATE FUNCTION mirv_auth.password_change(p_token bytea,p_target uuid,p_verified text,p_new text)
 RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; admin boolean; own_hash text; protected boolean;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id,instance_admin INTO actor,admin FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_target IS NULL THEN p_target:=actor; END IF;
 SELECT password_hash INTO own_hash FROM mirv_auth.credentials WHERE user_id=actor;
 IF p_verified IS NULL OR own_hash IS DISTINCT FROM p_verified
 THEN RAISE EXCEPTION 'credential changed' USING ERRCODE='M0023'; END IF;
 IF p_new IS NULL OR p_new !~ '^\$argon2id\$v=19\$m=65536,t=3,p=1\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}$'
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 IF p_target<>actor THEN
 IF NOT admin THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 SELECT instance_admin INTO protected FROM mirv_auth.credentials WHERE user_id=p_target;
 IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 IF protected THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 END IF;
 UPDATE mirv_auth.credentials SET password_hash=p_new WHERE user_id=p_target;
 DELETE FROM mirv_auth.sessions WHERE user_id=p_target;
 INSERT INTO mirv_auth.account_audit(actor_id,user_id,action)
 VALUES(actor,p_target,CASE WHEN actor=p_target THEN 'account.password.change' ELSE 'account.password.reset' END);
 END
$$;
REVOKE ALL ON FUNCTION mirv_auth.password_change(bytea,uuid,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mirv_auth.password_change(bytea,uuid,text,text) TO mirv_runtime;
