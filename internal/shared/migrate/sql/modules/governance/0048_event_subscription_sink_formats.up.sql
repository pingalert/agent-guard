-- AR-063c (AH-0186), governance 0048: the vendor SIEM sinks of the audit stream (R633 D22). A tenant event
-- subscription may name format sentinel (Microsoft Sentinel through the Azure Monitor Logs Ingestion API) or
-- secops (Google Security Operations UDM events) beside cloudevents and ocsf. Like ocsf, a sink subscription
-- names platform.audit.recorded alone and streams the tenant's audit chain through its cursor (shared 0030);
-- outbox-publisher sends each batch through internal/adapters/siemsink. Its secret_ref names the tenant's
-- credential document, in the same tenant namespace (the event_subscriptions_secret_ref CHECK is unchanged).
--
-- Expand only: the format CHECK admits two more values. Nothing else changes; no row changes.
ALTER TABLE event_subscriptions DROP CONSTRAINT event_subscriptions_format;
ALTER TABLE event_subscriptions ADD CONSTRAINT event_subscriptions_format
    CHECK (format IN ('cloudevents', 'ocsf', 'sentinel', 'secops'));
