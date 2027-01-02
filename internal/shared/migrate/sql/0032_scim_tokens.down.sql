-- Reverses shared migration 32: the SCIM token table, its guard and the tenant lookup. The runner refuses a
-- down that would drop rows.
DROP FUNCTION public.scim_token_tenant(text);
DROP TABLE scim_tokens;
DROP FUNCTION scim_tokens_guard();
