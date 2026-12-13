-- AR-072b (AH-0123), shared migration 22: the model gateway's durable spend. Postgres is the source of truth for
-- every tenant's model spend; the Valkey key modelgw:{tenant_id}:micros is only a write-through cache of
-- model_spend_balances (internal/exec/modelgw/spend_ledger.go and budget.go).
--
-- model_spend_ledger holds one immutable entry per write: a reservation before the provider call (reserve, with the
-- limit in force), its settlement or release (adjust, signed), or an operator correction (correction, written only
-- by the migration owner under change control). The AFTER INSERT trigger model_spend_apply moves the tenant's
-- model_spend_balances row by the entry's micros and bumps its revision, in the same transaction and under that
-- row's lock, and refuses a reservation that would pass its limit (SQLSTATE EHM01): the limit check is atomic across
-- replicas. An entry is applied once: the gateway inserts with ON CONFLICT (tenant_id, id) DO NOTHING and the
-- trigger fires only for inserted rows, so a retry with the same entry id never debits twice.
--
-- tenancy_app may read both tables, insert reserve and adjust entries, and create a zero balance row; it can neither
-- write a balance nor change or delete an entry. model_spend_apply is SECURITY DEFINER for that reason; under a
-- migration owner that does not bypass row-level security it still updates only the bound tenant's row.
--
-- Expand only: two tenant-scoped tables under FORCE RLS, two functions, three triggers, one index. No retention
-- path: entries are kept (open point O2, ruled R791); a later pruning task must carry pruned sums
-- forward.
CREATE TABLE model_spend_balances (
    tenant_id uuid PRIMARY KEY,
    spent_micros bigint NOT NULL DEFAULT 0 CHECK (spent_micros >= 0),
    revision bigint NOT NULL DEFAULT 0 CHECK (revision >= 0),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE model_spend_ledger (
    tenant_id uuid NOT NULL,
    id uuid NOT NULL,
    kind text NOT NULL CHECK (kind IN ('reserve', 'adjust', 'correction')),
    micros bigint NOT NULL CHECK (micros <> 0),
    limit_micros bigint CHECK (limit_micros > 0),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT model_spend_ledger_limit CHECK ((kind = 'reserve') = (limit_micros IS NOT NULL)),
    CONSTRAINT model_spend_ledger_reserve_positive CHECK (kind <> 'reserve' OR micros > 0)
);
CREATE INDEX model_spend_ledger_created ON model_spend_ledger (tenant_id, created_at);

ALTER TABLE model_spend_balances ENABLE ROW LEVEL SECURITY;
ALTER TABLE model_spend_balances FORCE ROW LEVEL SECURITY;
CREATE POLICY model_spend_balances_tenant ON model_spend_balances USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

ALTER TABLE model_spend_ledger ENABLE ROW LEVEL SECURITY;
ALTER TABLE model_spend_ledger FORCE ROW LEVEL SECURITY;
CREATE POLICY model_spend_ledger_tenant ON model_spend_ledger USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
-- The gateway writes reserve and adjust entries only; a correction is written by the migration owner, whom this
-- policy does not bind.
CREATE POLICY model_spend_ledger_gateway_kinds ON model_spend_ledger AS RESTRICTIVE FOR INSERT TO tenancy_app
    WITH CHECK (kind IN ('reserve', 'adjust'));

CREATE FUNCTION public.model_spend_apply() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
    UPDATE public.model_spend_balances
       SET spent_micros = spent_micros + NEW.micros, revision = revision + 1, updated_at = now()
     WHERE tenant_id = NEW.tenant_id
       AND (NEW.kind <> 'reserve' OR spent_micros + NEW.micros <= NEW.limit_micros);
    IF FOUND THEN
        RETURN NULL;
    END IF;
    IF NEW.kind = 'reserve' AND EXISTS (SELECT 1 FROM public.model_spend_balances WHERE tenant_id = NEW.tenant_id) THEN
        RAISE EXCEPTION 'model spend limit reached' USING ERRCODE = 'EHM01';
    END IF;
    RAISE EXCEPTION 'model spend balance missing' USING ERRCODE = 'EHM02';
END;
$$;

CREATE FUNCTION public.model_spend_ledger_reject_mutation() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    RAISE EXCEPTION 'model spend ledger entries are immutable' USING ERRCODE = '42501';
END;
$$;

CREATE TRIGGER model_spend_ledger_apply AFTER INSERT ON model_spend_ledger
    FOR EACH ROW EXECUTE FUNCTION public.model_spend_apply();
CREATE TRIGGER model_spend_ledger_no_update_delete BEFORE UPDATE OR DELETE ON model_spend_ledger
    FOR EACH ROW EXECUTE FUNCTION public.model_spend_ledger_reject_mutation();
CREATE TRIGGER model_spend_ledger_no_truncate BEFORE TRUNCATE ON model_spend_ledger
    FOR EACH STATEMENT EXECUTE FUNCTION public.model_spend_ledger_reject_mutation();

REVOKE ALL ON model_spend_balances FROM PUBLIC;
REVOKE ALL ON model_spend_ledger FROM PUBLIC;
REVOKE ALL ON FUNCTION public.model_spend_apply() FROM PUBLIC;
REVOKE ALL ON FUNCTION public.model_spend_ledger_reject_mutation() FROM PUBLIC;
GRANT SELECT, INSERT ON model_spend_ledger TO tenancy_app;
GRANT SELECT ON model_spend_balances TO tenancy_app;
GRANT INSERT (tenant_id) ON model_spend_balances TO tenancy_app;
