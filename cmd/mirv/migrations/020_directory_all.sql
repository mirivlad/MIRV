-- All accessible organization records, with server-side authorization before pagination.
CREATE OR REPLACE FUNCTION mirv_dir.read(p_token bytea,p_org uuid,p_book uuid,p_kind text,p_archived boolean,p_query text,p_offset integer) RETURNS jsonb
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; book uuid; result jsonb;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL OR (p_org IS NOT NULL AND p_book IS NOT NULL) THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_kind IS NULL OR p_kind NOT IN ('staff','department','location') OR p_archived IS NULL OR p_query IS NULL OR length(p_query)>255 OR p_offset IS NULL OR p_offset NOT BETWEEN 0 AND 100000 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 IF p_org IS NOT NULL THEN
 IF mirv_dir.org_role(actor,p_org) IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 SELECT id INTO book FROM mirv_dir.books WHERE org_id=p_org;
 ELSIF p_book IS NOT NULL THEN
 SELECT id INTO book FROM mirv_dir.books WHERE id=p_book AND org_id IS NULL AND custodian_id=actor;
 IF book IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 END IF;
 SELECT coalesce(jsonb_agg(to_jsonb(x) ORDER BY x.name,x.id),'[]') INTO result FROM (
 SELECT r.id,b.org_id,r.kind,r.name,r.code,r.parent_id,p.name AS parent_name,r.position,r.contact,r.notes,r.archived_at,r.version,r.updated_at
 FROM mirv_dir.records r JOIN mirv_dir.books b ON b.id=r.book_id LEFT JOIN mirv_dir.records p ON p.book_id=r.book_id AND p.id=r.parent_id
 WHERE (r.book_id=book OR (p_org IS NULL AND p_book IS NULL AND mirv_dir.org_role(actor,b.org_id) IS NOT NULL)) AND r.kind=p_kind AND (r.archived_at IS NOT NULL)=p_archived
 AND (p_query='' OR strpos(lower(r.name||' '||r.code||' '||r.position),lower(p_query))>0)
 ORDER BY r.name,r.id LIMIT 100 OFFSET p_offset
 ) x;
 RETURN result;
 END
$$;
