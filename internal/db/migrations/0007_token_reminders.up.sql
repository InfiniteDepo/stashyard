-- SPDX-License-Identifier: Apache-2.0
-- API key expiry reminders (requirements §7.2): one row per reminder sent, so each threshold is sent once per key
-- and expiry date across every node. Rotating a key gives it a new expiry date, and new reminders.
CREATE TABLE token_reminders (
    token_id   bigint NOT NULL REFERENCES tokens (id) ON DELETE CASCADE,
    expires_at timestamptz NOT NULL,
    -- Days before expiry: 30 or 7.
    days       int NOT NULL,
    sent_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (token_id, expires_at, days)
);
