-- Reverses governance 0048 (AR-063c): the format CHECK admits cloudevents and ocsf only again. It fails while a
-- sentinel or secops subscription exists (rows are retained, never deleted): a down runs only on an empty
-- local or CI database (docs/runbooks/failed-migration.md); elsewhere repair forward.
ALTER TABLE event_subscriptions DROP CONSTRAINT event_subscriptions_format;
ALTER TABLE event_subscriptions ADD CONSTRAINT event_subscriptions_format
    CHECK (format IN ('cloudevents', 'ocsf'));
