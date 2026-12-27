-- TMS #296 review e734499: recalculate identity conflict flags for the whole
-- old and new identity groups atomically after corrections, and backfill
-- missing legacy manufacturer/component_type fields from existing confirmed
-- observation links and their stored facts. Reuses the existing guard and
-- normalizers; unique indexes remain unchanged.
CREATE OR REPLACE FUNCTION mirv_inv.assets_identity_guard() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE s_key text; i_key text; m_key text; n integer; preserve boolean;
 BEGIN
 IF pg_trigger_depth() > 1 THEN RETURN NEW; END IF;
 PERFORM pg_advisory_xact_lock(736420112);
 s_key:=mirv_agent.normalize_identifier('serial',NEW.serial_number);
 m_key:=mirv_agent.normalize_manufacturer(NEW.manufacturer);
 IF NEW.org_id IS NULL OR s_key='' THEN NEW.serial_conflict:=false;
 ELSE
  preserve:=TG_OP='UPDATE' AND OLD.serial_conflict AND OLD.org_id=NEW.org_id
   AND OLD.kind=NEW.kind AND OLD.component_type=NEW.component_type
   AND mirv_agent.normalize_manufacturer(OLD.manufacturer)=m_key
   AND mirv_agent.normalize_identifier('serial',OLD.serial_number)=s_key;
  SELECT count(*) INTO n FROM mirv_inv.assets a
   WHERE a.id<>NEW.id AND a.org_id=NEW.org_id AND a.kind=NEW.kind
    AND mirv_agent.normalize_manufacturer(a.manufacturer)=m_key
    AND mirv_agent.normalize_identifier('serial',a.serial_number)=s_key
    AND (NEW.kind<>'component' OR a.component_type=NEW.component_type);
  IF n>0 THEN
   IF preserve THEN NEW.serial_conflict:=true;
   ELSE RAISE EXCEPTION 'duplicate serial number' USING ERRCODE='M0040'; END IF;
  ELSE NEW.serial_conflict:=false; END IF;
 END IF;
 i_key:=mirv_agent.normalize_identifier('inventory_number',NEW.inventory_number);
 IF NEW.org_id IS NULL OR i_key='' THEN NEW.inventory_conflict:=false;
 ELSE
  preserve:=TG_OP='UPDATE' AND OLD.inventory_conflict AND OLD.org_id=NEW.org_id
   AND mirv_agent.normalize_identifier('inventory_number',OLD.inventory_number)=i_key;
  SELECT count(*) INTO n FROM mirv_inv.assets a
   WHERE a.id<>NEW.id AND a.org_id=NEW.org_id
    AND mirv_agent.normalize_identifier('inventory_number',a.inventory_number)=i_key;
  IF n>0 THEN
   IF preserve THEN NEW.inventory_conflict:=true;
   ELSE RAISE EXCEPTION 'duplicate inventory number' USING ERRCODE='M0041'; END IF;
  ELSE NEW.inventory_conflict:=false; END IF;
 END IF;
 RETURN NEW;
 END
$$;

CREATE FUNCTION mirv_inv.recount_identity_conflicts() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE old_s text; new_s text; old_i text; new_i text; old_m text; new_m text;
 BEGIN
 IF pg_trigger_depth() > 1 THEN RETURN NULL; END IF;
 PERFORM pg_advisory_xact_lock(736420112);
 old_s:=mirv_agent.normalize_identifier('serial',OLD.serial_number);
 new_s:=mirv_agent.normalize_identifier('serial',NEW.serial_number);
 old_m:=mirv_agent.normalize_manufacturer(OLD.manufacturer);
 new_m:=mirv_agent.normalize_manufacturer(NEW.manufacturer);
 old_i:=mirv_agent.normalize_identifier('inventory_number',OLD.inventory_number);
 new_i:=mirv_agent.normalize_identifier('inventory_number',NEW.inventory_number);
 WITH affected AS (
  SELECT b.id FROM mirv_inv.assets b
  WHERE (OLD.org_id IS NOT NULL AND old_s<>'' AND b.org_id=OLD.org_id AND b.kind=OLD.kind
    AND mirv_agent.normalize_manufacturer(b.manufacturer)=old_m
    AND mirv_agent.normalize_identifier('serial',b.serial_number)=old_s
    AND (OLD.kind<>'component' OR b.component_type=OLD.component_type))
   OR (NEW.org_id IS NOT NULL AND new_s<>'' AND b.org_id=NEW.org_id AND b.kind=NEW.kind
    AND mirv_agent.normalize_manufacturer(b.manufacturer)=new_m
    AND mirv_agent.normalize_identifier('serial',b.serial_number)=new_s
    AND (NEW.kind<>'component' OR b.component_type=NEW.component_type))
   OR (OLD.org_id IS NOT NULL AND old_i<>'' AND b.org_id=OLD.org_id
    AND mirv_agent.normalize_identifier('inventory_number',b.inventory_number)=old_i)
   OR (NEW.org_id IS NOT NULL AND new_i<>'' AND b.org_id=NEW.org_id
    AND mirv_agent.normalize_identifier('inventory_number',b.inventory_number)=new_i)
 ), computed AS (
  SELECT a.id,
   (a.org_id IS NOT NULL AND mirv_agent.normalize_identifier('serial',a.serial_number)<>''
    AND EXISTS(SELECT 1 FROM mirv_inv.assets x
     WHERE x.id<>a.id AND x.org_id=a.org_id AND x.kind=a.kind
      AND mirv_agent.normalize_manufacturer(x.manufacturer)=mirv_agent.normalize_manufacturer(a.manufacturer)
      AND mirv_agent.normalize_identifier('serial',x.serial_number)=mirv_agent.normalize_identifier('serial',a.serial_number)
      AND (a.kind<>'component' OR x.component_type=a.component_type))) AS sc,
   (a.org_id IS NOT NULL AND mirv_agent.normalize_identifier('inventory_number',a.inventory_number)<>''
    AND EXISTS(SELECT 1 FROM mirv_inv.assets x
     WHERE x.id<>a.id AND x.org_id=a.org_id
      AND mirv_agent.normalize_identifier('inventory_number',x.inventory_number)=mirv_agent.normalize_identifier('inventory_number',a.inventory_number))) AS ic
  FROM mirv_inv.assets a
  WHERE a.id IN (SELECT id FROM affected)
 )
 UPDATE mirv_inv.assets a SET serial_conflict=c.sc,inventory_conflict=c.ic
 FROM computed c
 WHERE a.id=c.id
  AND (a.serial_conflict IS DISTINCT FROM c.sc OR a.inventory_conflict IS DISTINCT FROM c.ic);
 RETURN NULL;
 END
$$;
CREATE TRIGGER inventory_identity_recount AFTER UPDATE ON mirv_inv.assets
 FOR EACH ROW
 WHEN (OLD.org_id IS DISTINCT FROM NEW.org_id OR OLD.kind IS DISTINCT FROM NEW.kind
  OR OLD.component_type IS DISTINCT FROM NEW.component_type OR OLD.manufacturer IS DISTINCT FROM NEW.manufacturer
  OR OLD.serial_number IS DISTINCT FROM NEW.serial_number OR OLD.inventory_number IS DISTINCT FROM NEW.inventory_number)
 EXECUTE FUNCTION mirv_inv.recount_identity_conflicts();

-- Backfill missing identity fields for legacy cards from active confirmed
-- observation links and stored observation facts. Manual values are preserved;
-- contradictory facts, conflicted cards and all disputed final-key groups
-- (including collisions between simultaneously enriched cards or transient
-- current/final candidate keys during the mass UPDATE) stay untouched.
WITH candidates AS (
 SELECT a.id, a.kind, a.manufacturer, a.component_type,
  (SELECT CASE WHEN count(DISTINCT x.k)=1 THEN min(x.raw) END
   FROM (
    SELECT mirv_agent.normalize_manufacturer(mirv_agent.observation_manufacturer_value(o.facts)) k,
     mirv_agent.observation_manufacturer_value(o.facts) raw
    FROM mirv_agent.observation_assets m
    JOIN mirv_agent.observations o ON o.id=m.observation_id AND o.org_id=m.org_id
    WHERE m.asset_id=a.id AND m.org_id=a.org_id AND m.removed_at IS NULL
     AND o.manual_action NOT IN ('ignored','unlinked')
     AND ((a.kind='component' AND o.entity_kind='component')
      OR (a.kind<>'component' AND o.entity_kind='system'))
     AND mirv_agent.observation_manufacturer_value(o.facts)<>''
   ) x) AS mfr_value,
  (SELECT CASE WHEN count(DISTINCT y.t)=1 THEN min(y.t) END
   FROM (
    SELECT mirv_agent.observation_component_type(o.facts) t
    FROM mirv_agent.observation_assets m
    JOIN mirv_agent.observations o ON o.id=m.observation_id AND o.org_id=m.org_id
    WHERE m.asset_id=a.id AND m.org_id=a.org_id AND m.removed_at IS NULL
     AND o.manual_action NOT IN ('ignored','unlinked')
     AND a.kind='component' AND o.entity_kind='component'
     AND mirv_agent.observation_component_type(o.facts)<>''
   ) y) AS ctype,
  ((a.kind='component' AND a.component_type<>'' AND EXISTS(
     SELECT 1 FROM mirv_agent.observation_assets m
     JOIN mirv_agent.observations o ON o.id=m.observation_id AND o.org_id=m.org_id
     WHERE m.asset_id=a.id AND m.org_id=a.org_id AND m.removed_at IS NULL
      AND o.manual_action NOT IN ('ignored','unlinked')
      AND o.entity_kind='component' AND mirv_agent.observation_component_type(o.facts)<>''
      AND mirv_agent.observation_component_type(o.facts)<>a.component_type))
   OR (a.manufacturer<>'' AND EXISTS(
     SELECT 1 FROM mirv_agent.observation_assets m
     JOIN mirv_agent.observations o ON o.id=m.observation_id AND o.org_id=m.org_id
     WHERE m.asset_id=a.id AND m.org_id=a.org_id AND m.removed_at IS NULL
      AND o.manual_action NOT IN ('ignored','unlinked')
      AND ((a.kind='component' AND o.entity_kind='component')
       OR (a.kind<>'component' AND o.entity_kind='system'))
      AND mirv_agent.observation_manufacturer_value(o.facts)<>''
      AND mirv_agent.normalize_manufacturer(mirv_agent.observation_manufacturer_value(o.facts))
       <>mirv_agent.normalize_manufacturer(a.manufacturer)))) AS contradictory
 FROM mirv_inv.assets a
 WHERE a.org_id IS NOT NULL
  AND NOT a.serial_conflict AND NOT a.inventory_conflict
  AND (a.manufacturer='' OR (a.kind='component' AND a.component_type=''))
), desired AS (
 SELECT id,kind,
  CASE WHEN manufacturer='' AND mfr_value IS NOT NULL THEN mfr_value ELSE manufacturer END AS new_mfr,
  CASE WHEN kind='component' AND component_type='' AND ctype IS NOT NULL THEN ctype ELSE component_type END AS new_type
 FROM candidates
 WHERE NOT contradictory
  AND ((manufacturer='' AND mfr_value IS NOT NULL)
   OR (kind='component' AND component_type='' AND ctype IS NOT NULL))
), proposed AS (
 SELECT a.id,a.org_id,a.kind,
  a.component_type AS cur_type,a.manufacturer AS cur_mfr,
  d.new_type,d.new_mfr,
  mirv_agent.normalize_identifier('serial',a.serial_number) AS serial_key
 FROM mirv_inv.assets a JOIN desired d ON d.id=a.id
), final_rows AS (
 SELECT a.id,a.org_id,a.kind,
  a.component_type AS cur_type,a.manufacturer AS cur_mfr,
  CASE WHEN p.id IS NOT NULL THEN p.new_type ELSE a.component_type END AS final_type,
  CASE WHEN p.id IS NOT NULL THEN p.new_mfr ELSE a.manufacturer END AS final_mfr,
  p.id IS NOT NULL AS is_candidate,
  mirv_agent.normalize_identifier('serial',a.serial_number) AS serial_key
 FROM mirv_inv.assets a LEFT JOIN proposed p ON p.id=a.id
), keyed AS (
 SELECT id,org_id,kind,serial_key,is_candidate,cur_type,final_type,
  mirv_agent.normalize_manufacturer(cur_mfr) AS cur_mfr_key,
  mirv_agent.normalize_manufacturer(final_mfr) AS final_mfr_key
 FROM final_rows
), final_counts AS (
 SELECT org_id,kind,final_type,final_mfr_key,serial_key,count(*) AS n
 FROM keyed
 WHERE org_id IS NOT NULL AND serial_key<>''
 GROUP BY org_id,kind,final_type,final_mfr_key,serial_key
), disputed AS (
 SELECT k.id FROM keyed k
 WHERE k.is_candidate AND k.org_id IS NOT NULL AND k.serial_key<>''
  AND (
   EXISTS(SELECT 1 FROM final_counts c
    WHERE c.org_id=k.org_id AND c.kind=k.kind AND c.final_type=k.final_type
     AND c.final_mfr_key=k.final_mfr_key AND c.serial_key=k.serial_key AND c.n>1)
   OR EXISTS(SELECT 1 FROM keyed o
    WHERE o.id<>k.id AND o.is_candidate AND o.org_id=k.org_id AND o.kind=k.kind
     AND o.serial_key=k.serial_key AND o.cur_type=k.final_type AND o.cur_mfr_key=k.final_mfr_key)
   OR EXISTS(SELECT 1 FROM keyed o
    WHERE o.id<>k.id AND o.is_candidate AND o.org_id=k.org_id AND o.kind=k.kind
     AND o.serial_key=k.serial_key AND o.final_type=k.cur_type AND o.final_mfr_key=k.cur_mfr_key)
  )
)
UPDATE mirv_inv.assets a SET manufacturer=d.new_mfr,component_type=d.new_type
FROM desired d
WHERE a.id=d.id
 AND NOT EXISTS(SELECT 1 FROM disputed x WHERE x.id=a.id)
 AND (a.manufacturer IS DISTINCT FROM d.new_mfr OR a.component_type IS DISTINCT FROM d.new_type);

REVOKE ALL ON FUNCTION mirv_inv.recount_identity_conflicts() FROM PUBLIC,mirv_runtime;
