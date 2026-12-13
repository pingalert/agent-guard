-- Drops only the Kafka delivery cursor; outbox_events is untouched. A later enablement
-- replays the retained outbox history and consumers deduplicate.
DROP TABLE IF EXISTS outbox_sink_deliveries;
