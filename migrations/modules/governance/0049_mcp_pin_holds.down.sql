-- Reverses governance 0049 (AR-014d): the scores and their guard, then governance 0034's insert guard as 0034 wrote
-- it. Kept for parity only: module migrations are repaired forward, and docs/runbooks/failed-migration.md allows a
-- down only on an empty local or CI database. Versions already held stay held (the guard checks inserts only).
DROP TABLE tool_version_mcp_scores;
DROP FUNCTION agp_tool_version_mcp_score_guard();

CREATE OR REPLACE FUNCTION agp_tool_version_classification_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
DECLARE
    prev record;
    floor_risk agp_tool_base_risk := 'high';
    floor_reversibility agp_tool_reversibility := 'irreversible';
BEGIN
    IF NEW.classification = 'legacy' THEN
        RETURN NEW;
    END IF;
    SELECT v.base_risk, v.reversibility, (v.classification = 'held' AND c.ordinal IS NULL) AS pending INTO prev
      FROM tool_versions v
      LEFT JOIN tool_version_classifications c ON c.tenant_id = v.tenant_id AND c.tool_id = v.tool_id AND c.ordinal = v.ordinal
     WHERE v.tenant_id = NEW.tenant_id AND v.tool_id = NEW.tool_id AND v.ordinal < NEW.ordinal
     ORDER BY v.ordinal DESC LIMIT 1;
    IF FOUND AND NOT prev.pending THEN
        floor_risk := prev.base_risk;
        floor_reversibility := prev.reversibility;
    END IF;
    IF (NEW.base_risk < floor_risk OR NEW.reversibility < floor_reversibility) <> (NEW.classification = 'held') THEN
        RAISE EXCEPTION 'a tool version is held exactly when it lowers the previous class' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
