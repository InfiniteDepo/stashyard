-- SPDX-License-Identifier: Apache-2.0
-- Server-wide settings edited in the portal, the API or config as code (requirements §7.1, §8). A row overrides
-- the value from the configuration file or environment; deleting it returns to that value.
CREATE TABLE settings (
    key        text PRIMARY KEY,
    value      jsonb NOT NULL,
    updated_by text NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);
