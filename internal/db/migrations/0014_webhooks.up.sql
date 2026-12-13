-- SPDX-License-Identifier: Apache-2.0

-- Outbound webhooks (docs/how-to/webhooks.md).
CREATE TABLE webhooks (
    id            bigserial PRIMARY KEY,
    -- The repository whose events the webhook receives; NULL for a global webhook, which receives every event.
    repository_id bigint REFERENCES repositories (id) ON DELETE CASCADE,
    url           text NOT NULL,
    -- The signing secret, sealed with the secret box. Never returned by the API.
    secret        text NOT NULL,
    -- Event types, or '*' for all.
    events        text[] NOT NULL,
    enabled       boolean NOT NULL DEFAULT true,
    description   text NOT NULL DEFAULT '',
    created_by    text NOT NULL DEFAULT '',
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX webhooks_repository ON webhooks (repository_id);

-- The webhook outbox and delivery log: one row per event and webhook, inserted in the transaction that commits the
-- change. Workers on any node claim due rows with FOR UPDATE SKIP LOCKED under a lease, like export_outbox. A row is
-- kept once delivered (succeeded) or out of attempts (failed), as the delivery log, until it is pruned.
CREATE TABLE webhook_deliveries (
    id              bigserial PRIMARY KEY,
    webhook_id      bigint NOT NULL REFERENCES webhooks (id) ON DELETE CASCADE,
    -- Sent as X-Stashyard-Delivery: the same on every attempt of this row, so receivers can drop duplicates.
    delivery_id     uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    event           text NOT NULL,
    -- Deliveries of one webhook and resource (an artifact path, a release, a user) are made in order.
    resource        text NOT NULL,
    payload         jsonb NOT NULL,
    -- The delivery this one repeats, for redeliveries.
    redelivery_of   bigint,
    state           text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'running', 'succeeded', 'failed')),
    attempts        int NOT NULL DEFAULT 0,
    run_at          timestamptz NOT NULL DEFAULT now(),
    locked_by       text,
    locked_until    timestamptz,
    response_status int,
    duration_ms     int,
    last_error      text,
    delivered_at    timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now()
);

-- Claiming: unfinished rows, oldest first.
CREATE INDEX webhook_deliveries_due ON webhook_deliveries (run_at, id) WHERE state IN ('pending', 'running');
-- Ordering per webhook and resource.
CREATE INDEX webhook_deliveries_resource ON webhook_deliveries (webhook_id, resource, id)
    WHERE state IN ('pending', 'running');
-- Coalescing repeated download.blocked events of one artifact.
CREATE INDEX webhook_deliveries_recent ON webhook_deliveries (webhook_id, resource, event, created_at);
-- The delivery log of a webhook, newest first.
CREATE INDEX webhook_deliveries_log ON webhook_deliveries (webhook_id, id);
-- Pruning finished deliveries.
CREATE INDEX webhook_deliveries_finished ON webhook_deliveries (updated_at) WHERE state IN ('succeeded', 'failed');
