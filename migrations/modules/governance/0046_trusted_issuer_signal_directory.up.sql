-- AR-004c (AH-0178), governance 0046: the trusted-issuer directory for revocation signals (rulings R1176,
-- R1177; AH-0177 D15). The SSF receiver (internal/shared/ssf) verifies a Security Event Token against the
-- registration its (issuer, audience) selects; while a tenant is suspended or offboarding, a signal that only
-- restricts (an agent kill) must still be verified and applied.
--
-- agp_trusted_issuer_signal_directory() returns the columns, rows and subject narrowing of 0041's
-- agp_trusted_issuer_directory(), for the tenants whose state is active, suspended or offboarding. It serves
-- SETs only: federated tokens keep the active-only agp_trusted_issuer_directory() (Tool Gateway). An
-- offboarded tenant's registrations drop out. SECURITY DEFINER with a pinned search_path: it reads across
-- tenants only when the migration owner is a superuser or has BYPASSRLS (as 0041 assumes).
--
-- Backfill rule: none (a new function; no table or row changes).

CREATE FUNCTION agp_trusted_issuer_signal_directory()
RETURNS TABLE (id uuid, tenant_id uuid, issuer text, audience text, jwks_uri text, agent_claim text,
    max_lifetime_seconds integer, subjects jsonb)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
    SELECT t.id, t.tenant_id, t.issuer, t.audience, t.jwks_uri, t.agent_claim, t.max_lifetime_seconds,
           coalesce((SELECT jsonb_object_agg(s.key, s.value) FROM jsonb_each(t.subjects) s
                      JOIN public.agents a ON a.tenant_id = t.tenant_id AND a.id::text = s.value #>> '{}' AND a.deleted_at IS NULL),
                    '{}'::jsonb)
      FROM public.trusted_issuers t
      JOIN public.tenants tn ON tn.id = t.tenant_id AND tn.state IN ('active', 'suspended', 'offboarding')
     ORDER BY t.id
$$;

REVOKE ALL ON FUNCTION agp_trusted_issuer_signal_directory() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agp_trusted_issuer_signal_directory() TO tenancy_app;
