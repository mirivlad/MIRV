-- Integrated Vault storage. All runtime access is via session-checked entry
-- points; plaintext and the root key do not enter PostgreSQL.
CREATE SCHEMA mirv_vault;
REVOKE ALL ON SCHEMA mirv_vault FROM PUBLIC;
GRANT USAGE ON SCHEMA mirv_vault TO mirv_runtime;
CREATE TABLE mirv_vault.keys (
 org_id uuid NOT NULL REFERENCES mirv.organizations(id),
 generation integer NOT NULL CHECK(generation>0),
 root_key_id uuid NOT NULL CHECK(root_key_id<>'00000000-0000-0000-0000-000000000000'),
 envelope bytea NOT NULL CHECK(octet_length(envelope)=73 AND get_byte(envelope,0)=1),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(org_id,generation)
);
CREATE TABLE mirv_vault.records (
 org_id uuid NOT NULL,
 id uuid NOT NULL CHECK(id<>'00000000-0000-0000-0000-000000000000'),
 label text NOT NULL CHECK(length(btrim(label)) BETWEEN 1 AND 255),
 revision bigint NOT NULL CHECK(revision>0),
 acl_version bigint NOT NULL DEFAULT 1 CHECK(acl_version>0),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 archived_at timestamptz,
 PRIMARY KEY(org_id,id),
 UNIQUE(id)
);
CREATE TABLE mirv_vault.revisions (
 org_id uuid NOT NULL,
 record_id uuid NOT NULL,
 revision bigint NOT NULL CHECK(revision>0),
 generation integer NOT NULL,
 envelope bytea NOT NULL CHECK(octet_length(envelope) BETWEEN 41 AND 65577 AND get_byte(envelope,0)=1),
 actor_id uuid NOT NULL REFERENCES mirv.users(id),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(org_id,record_id,revision),
 FOREIGN KEY(org_id,record_id) REFERENCES mirv_vault.records(org_id,id),
 FOREIGN KEY(org_id,generation) REFERENCES mirv_vault.keys(org_id,generation)
);
ALTER TABLE mirv_vault.records ADD CONSTRAINT vault_current_revision
 FOREIGN KEY(org_id,id,revision) REFERENCES mirv_vault.revisions(org_id,record_id,revision)
 DEFERRABLE INITIALLY DEFERRED;
-- Bits are independent: metadata=1, reveal=2, write=4, grant=8.
CREATE TABLE mirv_vault.grants (
 org_id uuid NOT NULL,
 record_id uuid NOT NULL,
 user_id uuid NOT NULL,
 permissions integer NOT NULL CHECK(permissions BETWEEN 1 AND 15),
 PRIMARY KEY(org_id,record_id,user_id),
 FOREIGN KEY(org_id,record_id) REFERENCES mirv_vault.records(org_id,id),
 FOREIGN KEY(org_id,user_id) REFERENCES mirv.memberships(org_id,user_id) ON DELETE CASCADE
);
CREATE INDEX vault_grants_member ON mirv_vault.grants(org_id,user_id);
CREATE INDEX vault_records_label ON mirv_vault.records(org_id,label,id);

CREATE FUNCTION mirv_vault.grant_changed() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 BEGIN
 IF TG_OP='DELETE' THEN
  UPDATE mirv_vault.records SET acl_version=acl_version+1 WHERE org_id=OLD.org_id AND id=OLD.record_id;
  RETURN OLD;
 END IF;
 UPDATE mirv_vault.records SET acl_version=acl_version+1 WHERE org_id=NEW.org_id AND id=NEW.record_id;
 RETURN NEW;
 END
$$;
CREATE TRIGGER vault_grant_changed AFTER INSERT OR UPDATE OR DELETE ON mirv_vault.grants
 FOR EACH ROW EXECUTE FUNCTION mirv_vault.grant_changed();

-- No instance/organization-admin bypass. For creation only, organizational
-- owner/admin/editor roles can create a record and receive the initial grant.
CREATE FUNCTION mirv_vault.actor(p_token bytea,p_org uuid,p_id uuid,p_need integer) RETURNS uuid
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE a uuid; role_name text;
 BEGIN
 SELECT id INTO a FROM mirv_auth.session_user(p_token);
 SELECT m.role INTO role_name FROM mirv.memberships m JOIN mirv.organizations o ON o.id=m.org_id
 WHERE m.org_id=p_org AND m.user_id=a AND o.archived_at IS NULL;
 IF role_name IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_need=0 AND p_id IS NOT NULL THEN
  IF role_name NOT IN ('owner','admin','editor') THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 ELSIF p_need IN (1,2,4,8) AND p_id IS NOT NULL THEN
  IF NOT EXISTS(SELECT 1 FROM mirv_vault.grants g JOIN mirv_vault.records r
    ON r.org_id=g.org_id AND r.id=g.record_id
    WHERE g.org_id=p_org AND g.record_id=p_id AND g.user_id=a
      AND (g.permissions & p_need)=p_need AND r.archived_at IS NULL)
  THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 ELSE RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 RETURN a;
 END
$$;
CREATE FUNCTION mirv_vault.check_write(p_token bytea,p_org uuid,p_id uuid,p_expected bigint) RETURNS uuid
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE a uuid; current_rev bigint;
 BEGIN
 IF p_expected IS NULL OR p_expected<0 OR p_expected=9223372036854775807 THEN
  RAISE EXCEPTION 'invalid revision' USING ERRCODE='22023'; END IF;
 a:=mirv_vault.actor(p_token,p_org,p_id,CASE WHEN p_expected=0 THEN 0 ELSE 4 END);
 SELECT revision INTO current_rev FROM mirv_vault.records WHERE org_id=p_org AND id=p_id;
 IF (p_expected=0 AND current_rev IS NOT NULL) OR (p_expected>0 AND current_rev IS DISTINCT FROM p_expected)
 THEN RAISE EXCEPTION 'revision conflict' USING ERRCODE='M0011'; END IF;
 RETURN a;
 END
$$;
-- Prepare and save are called in one Go transaction, so a newly provisioned
-- organization key cannot be committed by the service without its first record.
CREATE FUNCTION mirv_vault.write_key(p_token bytea,p_org uuid,p_id uuid,p_expected bigint,p_root uuid,p_candidate bytea)
 RETURNS TABLE(generation integer,root_key_id uuid,envelope bytea)
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 PERFORM mirv_vault.check_write(p_token,p_org,p_id,p_expected);
 IF NOT EXISTS(SELECT 1 FROM mirv_vault.keys k WHERE k.org_id=p_org) THEN
  IF p_expected<>0 THEN RAISE EXCEPTION 'missing key' USING ERRCODE='M0014'; END IF;
  INSERT INTO mirv_vault.keys(org_id,generation,root_key_id,envelope) VALUES(p_org,1,p_root,p_candidate);
 END IF;
 RETURN QUERY SELECT k.generation,k.root_key_id,k.envelope FROM mirv_vault.keys k
  WHERE k.org_id=p_org ORDER BY k.generation DESC LIMIT 1;
 END
$$;
CREATE FUNCTION mirv_vault.put_record(p_token bytea,p_org uuid,p_id uuid,p_expected bigint,p_label text,p_generation integer,p_envelope bytea)
 RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE a uuid; next_rev bigint;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 a:=mirv_vault.check_write(p_token,p_org,p_id,p_expected);
 IF p_label IS NULL OR length(btrim(p_label)) NOT BETWEEN 1 AND 255 OR p_generation IS NULL
  OR p_generation IS DISTINCT FROM (SELECT max(generation) FROM mirv_vault.keys WHERE org_id=p_org)
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 next_rev:=p_expected+1;
 IF p_expected=0 THEN
  INSERT INTO mirv_vault.records(org_id,id,label,revision) VALUES(p_org,p_id,btrim(p_label),next_rev);
  INSERT INTO mirv_vault.grants(org_id,record_id,user_id,permissions) VALUES(p_org,p_id,a,15);
 ELSE
  UPDATE mirv_vault.records SET revision=next_rev,label=btrim(p_label),updated_at=clock_timestamp()
   WHERE org_id=p_org AND id=p_id;
 END IF;
 INSERT INTO mirv_vault.revisions(org_id,record_id,revision,generation,envelope,actor_id)
  VALUES(p_org,p_id,next_rev,p_generation,p_envelope,a);
 INSERT INTO mirv.audit_events(org_id,actor_id,action,object_type,object_id)
 VALUES(p_org,a,CASE WHEN p_expected=0 THEN 'vault.create' ELSE 'vault.update' END,'vault_record',p_id);
 RETURN next_rev;
 END
$$;
CREATE FUNCTION mirv_vault.metadata(p_token bytea,p_org uuid,p_id uuid)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE a uuid; result jsonb;
 BEGIN
 a:=mirv_vault.actor(p_token,p_org,p_id,1);
 SELECT jsonb_build_object('id',r.id,'label',r.label,'revision',r.revision,
  'acl_version',r.acl_version,'permissions',g.permissions,'updated_at',r.updated_at) INTO result
 FROM mirv_vault.records r JOIN mirv_vault.grants g ON g.org_id=r.org_id AND g.record_id=r.id
 WHERE r.org_id=p_org AND r.id=p_id AND g.user_id=a;
 RETURN result;
 END
$$;
-- The transaction must commit successfully after AEAD authentication and
-- before plaintext is delivered to a caller. A failed decrypt rolls back.
CREATE FUNCTION mirv_vault.reveal(p_token bytea,p_org uuid,p_id uuid,p_purpose text)
 RETURNS TABLE(revision bigint,generation integer,root_key_id uuid,key_envelope bytea,record_envelope bytea)
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE a uuid;
 BEGIN
 IF p_purpose IS NULL OR p_purpose NOT IN ('view','copy') THEN RAISE EXCEPTION 'invalid purpose' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(736420111);
 a:=mirv_vault.actor(p_token,p_org,p_id,2);
 INSERT INTO mirv.audit_events(org_id,actor_id,action,object_type,object_id)
 VALUES(p_org,a,'vault.reveal.'||p_purpose,'vault_record',p_id);
 RETURN QUERY SELECT v.revision,v.generation,k.root_key_id,k.envelope,v.envelope
 FROM mirv_vault.records r JOIN mirv_vault.revisions v ON v.org_id=r.org_id AND v.record_id=r.id AND v.revision=r.revision
 JOIN mirv_vault.keys k ON k.org_id=v.org_id AND k.generation=v.generation
 WHERE r.org_id=p_org AND r.id=p_id;
 END
$$;
CREATE FUNCTION mirv_vault.set_grant(p_token bytea,p_org uuid,p_id uuid,p_user uuid,p_permissions integer,p_expected bigint)
 RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE a uuid; current_acl bigint; changed boolean;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 a:=mirv_vault.actor(p_token,p_org,p_id,8);
 IF p_permissions IS NULL OR p_permissions NOT BETWEEN 0 AND 15 OR p_expected IS NULL OR p_user IS NULL
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT acl_version INTO current_acl FROM mirv_vault.records WHERE org_id=p_org AND id=p_id;
 IF current_acl IS DISTINCT FROM p_expected THEN RAISE EXCEPTION 'revision conflict' USING ERRCODE='M0011'; END IF;
 IF p_permissions>0 AND NOT EXISTS(SELECT 1 FROM mirv.memberships m JOIN mirv.users u ON u.id=m.user_id
   WHERE m.org_id=p_org AND m.user_id=p_user AND NOT u.disabled)
 THEN RAISE EXCEPTION 'invalid member' USING ERRCODE='M0022'; END IF;
 IF p_permissions=0 THEN
  DELETE FROM mirv_vault.grants WHERE org_id=p_org AND record_id=p_id AND user_id=p_user;
 ELSE
  INSERT INTO mirv_vault.grants(org_id,record_id,user_id,permissions) VALUES(p_org,p_id,p_user,p_permissions)
   ON CONFLICT(org_id,record_id,user_id) DO UPDATE SET permissions=excluded.permissions
   WHERE mirv_vault.grants.permissions<>excluded.permissions;
 END IF;
 changed:=FOUND;
 IF NOT EXISTS(SELECT 1 FROM mirv_vault.grants g JOIN mirv.users u ON u.id=g.user_id
  WHERE g.org_id=p_org AND g.record_id=p_id AND (g.permissions & 8)=8 AND NOT u.disabled)
 THEN RAISE EXCEPTION 'last grant manager' USING ERRCODE='M0020'; END IF;
 IF changed THEN
  INSERT INTO mirv.audit_events(org_id,actor_id,action,object_type,object_id)
  VALUES(p_org,a,'vault.grant.change','vault_record',p_id);
 END IF;
 RETURN (SELECT acl_version FROM mirv_vault.records WHERE org_id=p_org AND id=p_id);
 END
$$;
-- Prevent orphaning records when a membership or account is removed.
-- No hidden administrator override; grant management must be transferred
-- explicitly before the last active manager can be disabled or removed.
CREATE FUNCTION mirv_vault.prevent_manager_loss(p_user uuid,p_org uuid) RETURNS void
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 BEGIN
 IF EXISTS(SELECT 1 FROM mirv_vault.grants g
 WHERE g.user_id=p_user AND (p_org IS NULL OR p_org=g.org_id) AND (g.permissions & 8)=8
 AND NOT EXISTS(SELECT 1 FROM mirv_vault.grants h JOIN mirv.users u ON u.id=h.user_id
 WHERE h.org_id=g.org_id AND h.record_id=g.record_id AND h.user_id<>p_user
 AND (h.permissions & 8)=8 AND NOT u.disabled))
 THEN RAISE EXCEPTION 'last grant manager' USING ERRCODE='M0020'; END IF;
 END
$$;
CREATE FUNCTION mirv_vault.member_removing() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 BEGIN
 PERFORM mirv_vault.prevent_manager_loss(OLD.user_id,OLD.org_id);
 RETURN OLD;
 END
$$;
CREATE TRIGGER vault_member_removing BEFORE DELETE ON mirv.memberships
 FOR EACH ROW EXECUTE FUNCTION mirv_vault.member_removing();
CREATE FUNCTION mirv_vault.user_disabling() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 BEGIN
 IF NEW.disabled AND NOT OLD.disabled THEN
  PERFORM mirv_vault.prevent_manager_loss(OLD.id,NULL);
 END IF;
 RETURN NEW;
 END
$$;
CREATE TRIGGER vault_user_disabling BEFORE UPDATE OF disabled ON mirv.users
 FOR EACH ROW EXECUTE FUNCTION mirv_vault.user_disabling();

REVOKE ALL ON ALL TABLES IN SCHEMA mirv_vault FROM PUBLIC,mirv_runtime;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA mirv_vault FROM PUBLIC,mirv_runtime;
GRANT EXECUTE ON FUNCTION mirv_vault.write_key(bytea,uuid,uuid,bigint,uuid,bytea),
 mirv_vault.put_record(bytea,uuid,uuid,bigint,text,integer,bytea),
 mirv_vault.metadata(bytea,uuid,uuid),mirv_vault.reveal(bytea,uuid,uuid,text),
 mirv_vault.set_grant(bytea,uuid,uuid,uuid,integer,bigint) TO mirv_runtime;

-- Preserve existing purge behavior for organizations without any Vault key;
-- organizations with a key fail closed pending a reviewed Vault disposition.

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
 -- Fail closed as modules are added. Never implicitly cascade or detach
 -- business records; each new module must implement the lifecycle contract.
 IF EXISTS(SELECT 1 FROM pg_constraint c
 WHERE c.contype='f' AND c.confrelid='mirv.organizations'::regclass
 AND NOT(c.conrelid='mirv.memberships'::regclass AND c.conname='memberships_org_id_fkey')
 AND NOT(c.conrelid='mirv_kb.collections'::regclass AND c.conname='collections_org_id_fkey')
 AND NOT(c.conrelid='mirv_auth.integration_tokens'::regclass AND c.conname='integration_tokens_org_id_fkey')
 AND NOT(c.conrelid='mirv_dir.books'::regclass AND c.conname='books_org_id_fkey')
 AND NOT(c.conrelid='mirv_vault.keys'::regclass AND c.conname='keys_org_id_fkey'))
 THEN RAISE EXCEPTION 'unhandled dependencies' USING ERRCODE='M0003'; END IF;
 IF EXISTS(SELECT 1 FROM mirv_vault.keys WHERE org_id=p_id) THEN RAISE EXCEPTION 'unhandled dependencies' USING ERRCODE='M0003'; END IF;
 IF (EXISTS(SELECT 1 FROM mirv_kb.collections WHERE org_id=p_id) OR EXISTS(SELECT 1 FROM mirv_dir.records r JOIN mirv_dir.books b ON b.id=r.book_id WHERE b.org_id=p_id)) AND p_snapshot IS DISTINCT FROM (mirv_kb.purge_snapshot(p_id)->>'snapshot')
 THEN RAISE EXCEPTION 'impact changed' USING ERRCODE='M0012'; END IF;
 IF p_mode='detach' THEN
  UPDATE mirv_dir.books SET org_id=NULL,custodian_id=actor WHERE org_id=p_id;
  UPDATE mirv_kb.documents d SET acl_users='{}',acl_version=d.acl_version+1 FROM mirv_kb.collections c WHERE d.collection_id=c.id AND c.org_id=p_id;
  UPDATE mirv_kb.collections SET org_id=NULL,custodian_id=actor,acl_users='{}',acl_version=acl_version+1 WHERE org_id=p_id;
 ELSE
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
 -- Keep the request key as a tombstone; remove the organization name.
 UPDATE mirv_auth.org_requests SET name='' WHERE org_id=p_id;
 DELETE FROM mirv_auth.integration_tokens WHERE org_id=p_id;
 DELETE FROM mirv.memberships WHERE org_id=p_id;
 DELETE FROM mirv.organizations WHERE id=p_id;
 END
$$;
