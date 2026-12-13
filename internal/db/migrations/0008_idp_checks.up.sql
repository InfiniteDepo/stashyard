-- SPDX-License-Identifier: Apache-2.0
-- Users removed at their identity provider (requirements §7.2). idp_confirmed_at is when the provider last vouched
-- for an SSO or LDAP user: a sign-in, a refreshed OIDC token or a directory sync. idp_rejected_at is set when the
-- provider refused to refresh the user's token; their API keys stop working until they sign in again.
ALTER TABLE users
    ADD COLUMN idp_confirmed_at timestamptz,
    ADD COLUMN idp_rejected_at  timestamptz;

-- Grace period: the inactivity limit (auth.tokens.ssoInactivityLimit, 90 days by default) counts from now for
-- existing SSO and LDAP users, so nobody's keys stop when this version is installed.
UPDATE users SET idp_confirmed_at = now() WHERE source <> 'local';

-- OIDC refresh tokens kept to ask the provider, periodically, whether a user still exists. Sealed with the
-- secrets key; one per user, for the provider they last signed in with.
CREATE TABLE idp_refresh_tokens (
    user_id    bigint PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    provider   text NOT NULL,
    sealed     text NOT NULL,
    checked_at timestamptz NOT NULL DEFAULT now()
);
