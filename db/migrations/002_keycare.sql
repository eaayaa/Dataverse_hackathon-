-- HK 2026 Keycare : index additionnels pour la recherche forensique et file de réplication durable.

CREATE INDEX IF NOT EXISTS events_dst_ip ON events (dst_ip_pseudo, received_at DESC);
CREATE INDEX IF NOT EXISTS events_leaf_hash ON events (leaf_hash);

CREATE TABLE IF NOT EXISTS replication_outbox (
    batch_id        uuid        PRIMARY KEY,
    object_key      text        NOT NULL,
    manifest_key    text        NOT NULL,
    object_bytes    bytea       NOT NULL,
    manifest_bytes  bytea       NOT NULL,
    object_sha256   text        NOT NULL,
    manifest_sha256 text        NOT NULL,
    n1_done         boolean     NOT NULL DEFAULT false,
    n2_done         boolean     NOT NULL DEFAULT false,
    n3_done         boolean     NOT NULL DEFAULT false,
    created_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS replication_outbox_pending
    ON replication_outbox (created_at ASC)
    WHERE NOT (n1_done AND n2_done AND n3_done);
