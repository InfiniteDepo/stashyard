-- SPDX-License-Identifier: Apache-2.0
-- Identity and access (ADR 0011): users, groups, permission targets, API tokens, sessions, keyless CI trust rules
-- and the audit log.

-- A person or a service account. Local users have a password hash; SSO users have a source and external id.
CREATE TABLE users (
    id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    username        text NOT NULL UNIQUE CHECK (username ~ '^[a-z0-9][a-z0-9._@-]{0,127}$'),
    display_name    text NOT NULL DEFAULT '',
    email           text NOT NULL DEFAULT '',
    kind            text NOT NULL DEFAULT 'user' CHECK (kind IN ('user', 'service')),
    -- 'local', or 'oidc:<provider>', 'saml:<provider>', 'ldap'.
    source          text NOT NULL DEFAULT 'local',
    external_id     text,
    password_hash   text,
    admin           boolean NOT NULL DEFAULT false,
    disabled        boolean NOT NULL DEFAULT false,
    -- Service accounts belong to a group, whose members manage their tokens.
    owner_group_id  bigint,
    failed_logins   int NOT NULL DEFAULT 0,
    locked_until    timestamptz,
    last_login_at   timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (source, external_id),
    CHECK (kind = 'user' OR (password_hash IS NULL AND source = 'local'))
);

CREATE TABLE groups (
    id                  bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name                text NOT NULL UNIQUE CHECK (name ~ '^[a-z0-9][a-z0-9._-]{0,127}$'),
    description         text NOT NULL DEFAULT '',
    -- Group names or ids from OIDC/SAML/LDAP claims that map to this group at each login.
    external_names      text[] NOT NULL DEFAULT '{}',
    -- Per-group API key policy; NULL means the global setting.
    token_max_lifetime  interval,
    created_at          timestamptz NOT NULL DEFAULT now(),
    updated_at          timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX groups_external_names ON groups USING gin (external_names);

ALTER TABLE users ADD CONSTRAINT users_owner_group FOREIGN KEY (owner_group_id) REFERENCES groups (id)
    ON DELETE RESTRICT;

-- Membership; 'sso' rows are replaced at each SSO login from the group claims, 'manual' rows are kept.
CREATE TABLE group_members (
    group_id   bigint NOT NULL REFERENCES groups (id) ON DELETE CASCADE,
    user_id    bigint NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    origin     text NOT NULL DEFAULT 'manual' CHECK (origin IN ('manual', 'sso')),
    PRIMARY KEY (group_id, user_id)
);
CREATE INDEX group_members_user ON group_members (user_id);

-- A permission target: repositories (names or patterns), optional path patterns, and grants of actions.
CREATE TABLE permission_targets (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name          text NOT NULL UNIQUE CHECK (name ~ '^[a-z0-9][a-z0-9._-]{0,127}$'),
    repositories  text[] NOT NULL,
    paths         text[] NOT NULL DEFAULT '{}',
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE permission_grants (
    target_id  bigint NOT NULL REFERENCES permission_targets (id) ON DELETE CASCADE,
    user_id    bigint REFERENCES users (id) ON DELETE CASCADE,
    group_id   bigint REFERENCES groups (id) ON DELETE CASCADE,
    actions    text[] NOT NULL,
    CHECK ((user_id IS NULL) <> (group_id IS NULL))
);
CREATE UNIQUE INDEX permission_grants_user ON permission_grants (target_id, user_id) WHERE user_id IS NOT NULL;
CREATE UNIQUE INDEX permission_grants_group ON permission_grants (target_id, group_id) WHERE group_id IS NOT NULL;

-- API keys. Only a SHA-256 hash of the secret is stored; the secret is shown once at creation.
CREATE TABLE tokens (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id       bigint NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    name          text NOT NULL CHECK (name <> '' AND length(name) <= 128),
    hash          bytea NOT NULL UNIQUE,
    -- First characters of the secret, to recognise a key in lists.
    hint          text NOT NULL,
    -- Repository names or patterns the key is limited to; empty means everything its owner can access.
    repositories  text[] NOT NULL DEFAULT '{}',
    read_only     boolean NOT NULL DEFAULT false,
    -- 'api' for user-created keys, 'ci' for short-lived keys from a keyless CI exchange.
    origin        text NOT NULL DEFAULT 'api' CHECK (origin IN ('api', 'ci')),
    expires_at    timestamptz,
    created_at    timestamptz NOT NULL DEFAULT now(),
    last_used_at  timestamptz,
    last_used_ip  text
);
CREATE INDEX tokens_user ON tokens (user_id);
CREATE INDEX tokens_expires_at ON tokens (expires_at);

-- Portal sessions. Only a hash of the cookie value is stored, so sessions work on any node and can be revoked.
CREATE TABLE sessions (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id       bigint NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    hash          bytea NOT NULL UNIQUE,
    expires_at    timestamptz NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    ip            text NOT NULL DEFAULT '',
    user_agent    text NOT NULL DEFAULT ''
);
CREATE INDEX sessions_user ON sessions (user_id);
CREATE INDEX sessions_expires_at ON sessions (expires_at);

-- Keyless CI: an OIDC token from a trusted issuer whose claims match is exchanged for a short-lived key of a
-- service account.
CREATE TABLE ci_trust_rules (
    id                  bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name                text NOT NULL UNIQUE CHECK (name ~ '^[a-z0-9][a-z0-9._-]{0,127}$'),
    issuer              text NOT NULL,
    audience            text NOT NULL,
    -- Claim name to glob pattern, all of which must match, e.g. {"repository": "example-org/example-repo"}.
    claims              jsonb NOT NULL DEFAULT '{}',
    service_account_id  bigint NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    repositories        text[] NOT NULL DEFAULT '{}',
    read_only           boolean NOT NULL DEFAULT false,
    token_lifetime      interval NOT NULL DEFAULT '1 hour',
    created_at          timestamptz NOT NULL DEFAULT now(),
    updated_at          timestamptz NOT NULL DEFAULT now()
);

-- SAML assertion ids already consumed, so a captured assertion cannot be replayed on any node.
CREATE TABLE sso_replay (
    id          text PRIMARY KEY,
    expires_at  timestamptz NOT NULL
);
CREATE INDEX sso_replay_expires_at ON sso_replay (expires_at);

-- Who did what, when, from where. Rows are never updated.
CREATE TABLE audit_log (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at         timestamptz NOT NULL DEFAULT now(),
    actor      text NOT NULL,
    action     text NOT NULL,
    target     text NOT NULL DEFAULT '',
    ip         text NOT NULL DEFAULT '',
    success    boolean NOT NULL DEFAULT true,
    details    jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX audit_log_at ON audit_log (at);
CREATE INDEX audit_log_actor ON audit_log (actor, at);
CREATE INDEX audit_log_action ON audit_log (action, at);
