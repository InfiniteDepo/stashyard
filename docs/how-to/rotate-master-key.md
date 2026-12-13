<!-- SPDX-License-Identifier: Apache-2.0 -->

# Rotating the master key

Stashyard encrypts the secrets it stores with envelope encryption: each secret has its own random data key, and
the data key is encrypted (wrapped) with the master key, `secrets.key`. Rotating the master key re-wraps the data
keys; the secrets themselves are not decrypted. The settings are described in
[Configuration](../configuration.md).

What is stored encrypted:

- remote repositories' upstream passwords and export targets' credentials (`accountKey`, `sasToken`,
  `secretAccessKey`), in the repository definitions;
- webhook signing secrets;
- OIDC refresh tokens and GitHub OAuth tokens kept for the identity provider checks;
- apk repositories' signing keys and Composer remotes' GitHub tokens, stored as files in the repositories.

Each stored value names the master key that wrapped its data key by the key's ID: the first 8 hex digits of a hash
of the key. Values stored before key IDs were recorded name none; they are opened with whichever configured key
fits, and `rewrap` records their key. To print the ID of a key:

```sh
stashyard admin key-id < old.key       # or paste the key at the prompt
```

## Before you start

- **Keep apt and rpm signing keys.** apt and rpm signing keys, single sign-on state and short-lived upload and
  registry tokens are derived from the master key, not stored, so they change with it. Unless you rotate because
  the key leaked, set `secrets.derivationKey` to the current key first (one rolling restart): clients keep
  trusting the repositories' signing keys. After a leak, let them change, and give clients the new public keys
  ([apt](../formats/apt.md), [RPM](../formats/rpm.md)). apk signing keys are stored, not derived: they are
  re-wrapped like the other secrets and do not change.
- **Back up the old key.** Database backups taken before the rotation still need it, and so do blobs the old
  values were stored in until garbage collection removes them.

## Steps

1. **Generate the new key**: `openssl rand -base64 32`. Store it where the current key is (a Kubernetes secret,
   Azure Key Vault, a file).

2. **Make it the current key and move the old one to the previous keys**, on every node:

    ```yaml
    secrets:
      key: keyvault:https://example-vault.vault.azure.net/secrets/stashyard-secrets-key-2   # the new key
      previousKeys:
        - keyvault:https://example-vault.vault.azure.net/secrets/stashyard-secrets-key     # the old key
      derivationKey: keyvault:https://example-vault.vault.azure.net/secrets/stashyard-secrets-key
    ```

    Or with environment variables: `STASHYARD_SECRETS_KEY`, and `STASHYARD_SECRETS_PREVIOUS_KEYS` (comma-separated,
    or `STASHYARD_SECRETS_PREVIOUS_KEYS_FILE` naming a file with one key per line).

3. **Roll the nodes.** Restart them one at a time. Each logs its keys' IDs at startup (`secrets master keys`).
    While the roll is under way, a node that has not restarted yet cannot open a secret a restarted node stored
    with the new key (a password changed, a webhook created). To avoid even that, roll twice: first add the new key
    to `previousKeys` only, then make it the current key as above.

4. **Run the rewrap**, on any machine with the node configuration (a node's container will do), while the nodes
    serve traffic:

    ```sh
    stashyard admin rewrap -dry-run     # what is sealed with which key; changes nothing
    stashyard admin rewrap
    ```

    It re-wraps every stored value in batches of 100 rows (`-batch-size`), each batch in its own transaction, and
    prints a summary per kind of secret. It is idempotent and resumable: if it stops (a failover, Ctrl-C), run it
    again and it carries on with what is left. Runs on several machines at once take turns under a cluster-wide
    lock, and a value changed by a user meanwhile is left as written (writes always use the current key). Values
    it cannot re-wrap (sealed with a key that is not configured, or unreadable) are listed, and the command exits
    with status 1 after re-wrapping the others.

5. **Watch the metric.** `stashyard_secrets_on_old_keys{key_id="<old key ID>"}` falls to 0 within about 5 minutes
    of the rewrap ([Observability](../observability.md#secrets)); the end of `stashyard admin rewrap` says the same.
    If it does not reach 0, run the rewrap again and look at the values it lists.

6. **Remove the old key** from `previousKeys` and roll the nodes again. Keep `derivationKey` if you set it.

A node started without a key that stored secrets still need refuses to start, with an error naming the key's ID
and how many secrets need it:

```text
stored secrets need master keys this node does not have: 3 sealed with master key 1a2b3c4d. Add those keys to
secrets.previousKeys (STASHYARD_SECRETS_PREVIOUS_KEYS) and restart; ...
```

Put the key back in `previousKeys`, or, if it is lost, set `secrets.allowMissingKeys: true`
(`STASHYARD_SECRETS_ALLOW_MISSING_KEYS`) to start anyway: the secrets sealed with the lost key then fail when used.
`stashyard admin rewrap -dry-run` lists them; set each again (a repository's password, a webhook's secret, an
export target's credentials, a Composer remote's GitHub token; users sign in again for their identity provider
tokens), then remove `allowMissingKeys`. An apk repository whose signing key was sealed with a lost key cannot sign
its indexes until its `_apk/key` file is removed; a new key is then generated, which clients must install.
