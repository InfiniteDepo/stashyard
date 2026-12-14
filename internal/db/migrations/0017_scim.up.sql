-- SPDX-License-Identifier: Apache-2.0
-- SCIM 2.0 provisioning (docs/how-to/scim.md, ADR 0019): identity providers create, update, disable and delete
-- users and groups through /scim/v2 with a bearer token of their own.

-- The constraints and the trigger below lock users, groups and group_members briefly. Give up rather than queue
-- behind long transactions (which would stall every sign-in behind this one); the migration is retried on the next
-- start.
SET LOCAL lock_timeout = '10s';

-- Usernames may be email addresses with '+' and up to 256 characters, as SCIM userNames and SAML name ids often
-- are. Every existing username matches the wider rule.
ALTER TABLE users DROP CONSTRAINT users_username_check;
ALTER TABLE users ADD CONSTRAINT users_username_check CHECK (username ~ '^[a-z0-9][a-z0-9._@+-]{0,255}$');

ALTER TABLE users
    -- The provider (an OIDC or SAML provider name) whose SCIM client manages the user; NULL for others.
    ADD COLUMN scim_provider    text,
    -- The SCIM resource's externalId and userName as the provider sent them.
    ADD COLUMN scim_external_id text,
    ADD COLUMN scim_user_name   text,
    -- The lowercased name a SCIM userName must equal to match this user: set by SCIM and at each sign-in (the SAML
    -- name id, or the OIDC provider's scimUserNameClaim). A user SCIM creates has no external_id until their first
    -- sign-in, which finds them by it.
    ADD COLUMN idp_user_name    text,
    -- The immutable ids of the user's last sign-in that SCIM's externalId may hold (OIDC sub and oid, SAML NameID):
    -- SCIM finds an existing user by them without waiting for another sign-in.
    ADD COLUMN idp_subject_ids  text[] NOT NULL DEFAULT '{}',
    -- When SCIM set active=false (the user and their keys are disabled, reversibly), and when SCIM deleted the user
    -- (their keys and sessions are revoked; the row stays for the audit log and uploader names).
    ADD COLUMN scim_disabled_at timestamptz,
    ADD COLUMN scim_deleted_at  timestamptz,
    -- When SCIM asked to disable a user an admin had already disabled: SCIM does not take that disable over, but an
    -- admin who enables the user later gets SCIM's disable in its place.
    ADD COLUMN scim_inactive_requested_at timestamptz;
CREATE INDEX users_source_lower_external_id ON users (source, lower(external_id));
CREATE INDEX users_idp_user_name ON users (source, idp_user_name) WHERE idp_user_name IS NOT NULL;
-- At most one live SCIM user of a provider per name, so a sign-in never has two to choose between.
CREATE UNIQUE INDEX users_scim_idp_user_name ON users (source, lower(idp_user_name))
    WHERE scim_provider IS NOT NULL AND scim_deleted_at IS NULL;
CREATE INDEX users_idp_subject_ids ON users USING gin (idp_subject_ids);
CREATE INDEX users_unbound_scim_external_id ON users (source, scim_external_id)
    WHERE scim_provider IS NOT NULL AND external_id IS NULL;
-- A user SCIM created for someone who already had an account (whose name at sign-in SCIM's matching did not know)
-- is merged into that account at their next sign-in, and removed. The identity provider keeps the SCIM id it was
-- given: it names the account it was merged into.
CREATE TABLE scim_user_aliases (
    old_id  bigint PRIMARY KEY,
    user_id bigint NOT NULL REFERENCES users (id) ON DELETE CASCADE
);
CREATE INDEX scim_user_aliases_user ON scim_user_aliases (user_id);

-- A key disabled with its owner by SCIM: it is refused until the owner is enabled again, and revoked for good once
-- it has been disabled for auth.scim.revokeDisabledAfter.
ALTER TABLE tokens ADD COLUMN disabled_at timestamptz;
CREATE INDEX tokens_disabled_at ON tokens (disabled_at) WHERE disabled_at IS NOT NULL;

-- A group linked to a provider's SCIM group: one SCIM created (scim_created), or an existing group an admin mapped
-- to it. SCIM only ever finds groups linked to its own provider.
ALTER TABLE groups
    ADD COLUMN scim_provider     text,
    ADD COLUMN scim_display_name text,
    ADD COLUMN scim_external_id  text,
    ADD COLUMN scim_created      boolean NOT NULL DEFAULT false,
    ADD CONSTRAINT groups_scim_link CHECK ((scim_provider IS NULL) = (scim_display_name IS NULL));
CREATE UNIQUE INDEX groups_scim_display_name ON groups (scim_provider, lower(scim_display_name))
    WHERE scim_provider IS NOT NULL;

-- Who put a member in a group: 'local' (an admin or configuration as code), 'sso' (the group claims of their last
-- sign-in) and 'scim:<provider>'. The row is deleted when the last source goes. The primary key stays
-- (group_id, user_id): nodes of the previous release, during a rolling upgrade, write ON CONFLICT (group_id, user_id)
-- and know only origin. The trigger keeps the two in step: origin is derived from sources ('manual' while 'local'
-- is one, else 'sso' while that is one, else 'scim'), and a row an older node inserts or re-marks with origin alone
-- gets the matching source.
ALTER TABLE group_members ADD COLUMN sources text[] NOT NULL DEFAULT '{local}' CHECK (cardinality(sources) > 0);
UPDATE group_members SET sources = '{sso}' WHERE origin = 'sso';
ALTER TABLE group_members DROP CONSTRAINT group_members_origin_check;
ALTER TABLE group_members ADD CONSTRAINT group_members_origin_check CHECK (origin IN ('manual', 'sso', 'scim'));

CREATE FUNCTION group_members_sources() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.origin = 'sso' AND NEW.sources = '{local}' THEN
            NEW.sources := '{sso}';
        END IF;
    ELSIF NEW.sources IS NOT DISTINCT FROM OLD.sources AND NEW.origin IS DISTINCT FROM OLD.origin THEN
        IF NEW.origin = 'manual' AND NOT 'local' = ANY (NEW.sources) THEN
            NEW.sources := NEW.sources || '{local}'::text[];
        ELSIF NEW.origin = 'sso' AND NOT 'sso' = ANY (NEW.sources) THEN
            NEW.sources := NEW.sources || '{sso}'::text[];
        END IF;
    END IF;
    NEW.origin := CASE WHEN 'local' = ANY (NEW.sources) THEN 'manual'
                       WHEN 'sso' = ANY (NEW.sources) THEN 'sso'
                       ELSE 'scim' END;
    RETURN NEW;
END
$$;
CREATE TRIGGER group_members_sources BEFORE INSERT OR UPDATE ON group_members
    FOR EACH ROW EXECUTE FUNCTION group_members_sources();

-- Nodes of the previous release delete by origin: DELETE ... origin = 'sso' at each sign-in, and origin = 'manual'
-- when an admin sets a group's members. On a row with more than one source, that would drop the other sources (a
-- SCIM membership the identity provider will not send again). This trigger turns such a delete into the removal of
-- the source the row's origin stands for, and keeps the row. This release deletes only rows with a single source
-- (and, by cascade, the rows of a deleted user or group, which this trigger leaves alone: pg_trigger_depth() is 1
-- only for a DELETE statement on group_members itself).
CREATE FUNCTION group_members_keep_sources() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    gone text := CASE OLD.origin WHEN 'manual' THEN 'local' WHEN 'sso' THEN 'sso' END;
BEGIN
    IF pg_trigger_depth() = 1 AND cardinality(OLD.sources) > 1 AND gone = ANY (OLD.sources) THEN
        UPDATE group_members SET sources = array_remove(sources, gone)
            WHERE group_id = OLD.group_id AND user_id = OLD.user_id;
        RETURN NULL;
    END IF;
    RETURN OLD;
END
$$;
CREATE TRIGGER group_members_keep_sources BEFORE DELETE ON group_members
    FOR EACH ROW EXECUTE FUNCTION group_members_keep_sources();

-- SCIM bearer tokens, one or more per identity provider: only a SHA-256 hash is stored. A token acts only on its
-- provider's users and groups, and only on /scim/v2.
CREATE TABLE scim_tokens (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    provider     text NOT NULL CHECK (provider ~ '^[a-z0-9][a-z0-9-]{0,31}$'),
    name         text NOT NULL CHECK (name <> '' AND length(name) <= 128),
    hash         bytea NOT NULL UNIQUE,
    hint         text NOT NULL,
    created_by   text NOT NULL DEFAULT '',
    created_at   timestamptz NOT NULL DEFAULT now(),
    last_used_at timestamptz
);
