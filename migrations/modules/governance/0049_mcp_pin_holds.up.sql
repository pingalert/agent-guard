-- AR-014d (AH-0185), governance 0049: every version that pins an upstream MCP definition is held for a
-- change-approver, and the scores of each pinned definition are kept.
--
-- agp_tool_version_classification_guard (governance 0034) is replaced. A new version that lowers the floor is held,
-- as before. A version of a tool bound to an MCP server (tools.mcp_server_ref set) may also be held when it does not
-- lower the floor: it may pin a definition, whose row (governance 0047) is written after the version's in the same
-- transaction, so this guard cannot see it. Any other version that does not lower the floor is refused held, with
-- 0034's message. The tool registry holds every version that pins a definition; its approval is 0034's
-- tool_classification change request, decided by a change-approver who is not the version's author.
--
--   tool_version_mcp_scores  one row per version pinned from this migration on: the injection detector's score,
--                            signals and flag over the definition's text (internal/shared/mcpdef ScoreInjection) and,
--                            when a model classifier is composed (AR-022b), its status, name and score. Written by the
--                            tool registry in the version's own transaction, only for a held version; never changed or
--                            removed.
--
-- Backfill rule: none. Pins made before this migration keep their classification and have no score row; the
-- registry scores their stored definition on every read. Locks: the function is replaced in place (its trigger and
-- grants stay); the new table's foreign key briefly takes SHARE ROW EXCLUSIVE on tool_version_mcp_definitions.

CREATE OR REPLACE FUNCTION agp_tool_version_classification_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
DECLARE
    prev record;
    floor_risk agp_tool_base_risk := 'high';
    floor_reversibility agp_tool_reversibility := 'irreversible';
    lowers boolean;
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
    lowers := NEW.base_risk < floor_risk OR NEW.reversibility < floor_reversibility;
    IF lowers AND NEW.classification <> 'held' THEN
        RAISE EXCEPTION 'a tool version is held exactly when it lowers the previous class' USING ERRCODE = '23514';
    END IF;
    IF NOT lowers AND NEW.classification = 'held' AND NOT EXISTS (SELECT 1 FROM tools t
        WHERE t.tenant_id = NEW.tenant_id AND t.id = NEW.tool_id AND t.mcp_server_ref IS NOT NULL) THEN
        RAISE EXCEPTION 'a tool version is held exactly when it lowers the previous class' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TABLE tool_version_mcp_scores (
    tenant_id uuid NOT NULL,
    tool_id uuid NOT NULL,
    ordinal integer NOT NULL,
    injection_score integer NOT NULL,
    injection_signals text[] NOT NULL,
    injection_flagged boolean NOT NULL,
    model_status text,
    model_classifier text,
    model_score integer,
    scored_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, tool_id, ordinal),
    CONSTRAINT tool_version_mcp_scores_definition FOREIGN KEY (tenant_id, tool_id, ordinal) REFERENCES tool_version_mcp_definitions (tenant_id, tool_id, ordinal),
    CONSTRAINT tool_version_mcp_scores_injection CHECK (injection_score BETWEEN 0 AND 100 AND cardinality(injection_signals) <= 16
        AND (injection_score < 70 OR injection_flagged)),
    CONSTRAINT tool_version_mcp_scores_model CHECK ((model_status IS NULL OR model_status IN ('scored', 'unusable', 'unavailable', 'not_entitled'))
        AND (model_score IS NOT NULL) = (model_status IS NOT DISTINCT FROM 'scored')
        AND (model_classifier IS NOT NULL) = (model_status IS NOT DISTINCT FROM 'scored')
        AND (model_score IS NULL OR model_score BETWEEN 0 AND 100)
        AND (model_classifier IS NULL OR char_length(model_classifier) BETWEEN 1 AND 128))
);

-- Scores are kept only for a held version: a version the registry pins is always held (AR-014d).
CREATE FUNCTION agp_tool_version_mcp_score_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM tool_versions v WHERE v.tenant_id = NEW.tenant_id AND v.tool_id = NEW.tool_id
        AND v.ordinal = NEW.ordinal AND v.classification = 'held') THEN
        RAISE EXCEPTION 'an mcp definition is scored only for a held version' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER tool_version_mcp_scores_guard
    BEFORE INSERT ON tool_version_mcp_scores
    FOR EACH ROW EXECUTE FUNCTION agp_tool_version_mcp_score_guard();
CREATE TRIGGER tool_version_mcp_scores_immutable
    BEFORE UPDATE OR DELETE ON tool_version_mcp_scores
    FOR EACH ROW EXECUTE FUNCTION agp_tool_reject_mutation();

ALTER TABLE tool_version_mcp_scores ENABLE ROW LEVEL SECURITY;
ALTER TABLE tool_version_mcp_scores FORCE ROW LEVEL SECURITY;

CREATE POLICY tool_version_mcp_scores_tenant_isolation ON tool_version_mcp_scores
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

REVOKE ALL ON tool_version_mcp_scores FROM PUBLIC;
REVOKE ALL ON FUNCTION agp_tool_version_mcp_score_guard() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agp_tool_version_mcp_score_guard() TO tenancy_app;
GRANT SELECT, INSERT ON tool_version_mcp_scores TO tenancy_app;
