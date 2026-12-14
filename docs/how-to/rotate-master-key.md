---
title: "Rotate the master key"
description: "Rotate the Stashyard master key that wraps stored secrets: add the new key, keep old ones decrypt-only, run stashyard admin rewrap and watch metrics to finish."
---
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Rotating the master key

Stashyard encrypts the secrets it stores with envelope encryption: each secret has its own random data key, and
the data key is encrypted (wrapped) with the master key, `secrets.key`. Rotating the master key re-wraps the data
keys; the secrets themselves are not decrypted. The settings are described in [Configuration](../configuration.md).

What is stored encrypted:

- remote repositories' upstream passwords and export targets' credentials (`accountKey`, `sasToken`,
  `secretAccessKey`), in the repository definitions;
- webhook signing secrets;
- OIDC refresh tokens and GitHub OAuth tokens kept for the identity provider checks;
- the replication key this site presents to each [replication peer](../replication.md), and the link keys it shares
  with each peer (the current one and, during a rotation, the next);
- apk repositories' signing keys, a replica's copy of its home's apt and rpm signing seed, and Composer remotes'
  GitHub tokens, stored as files in the repositories.

Each stored value names the master key that wrapped its data key by the key's ID: 8 hex digits of an HMAC keyed
with the key. Values stored before key IDs were recorded name none; they are opened with whichever configured key
fits, and `rewrap` records their key. To print the ID of a key:

```sh
stashyard admin key-id < old.key       # or paste the key at the prompt
```

## Derived keys

apt and rpm signing keys, single sign-on state and short-lived upload and registry tokens are not stored: they are
derived from a *derivation key*, which by default comes from `secrets.key`. Changing `secrets.key` alone would
change them all, and apt and rpm clients would reject the repositories. To keep them, set `secrets.derivationKey`
to the old key's derivation key, which `stashyard admin derivation-key` prints:

```sh
stashyard admin derivation-key < old.key
```

It is not the old master key (it cannot open anything sealed with it), so the old key can still be removed. The
cluster records a fingerprint of its derivation key (an HMAC keyed with it) in the database, and a node whose
derivation key differs refuses to start, naming the recorded fingerprint. After a leak, let the derived keys
change instead: set `secrets.allowDerivationChange` (`STASHYARD_SECRETS_ALLOW_DERIVATION_CHANGE`) to the recorded
fingerprint that error names. The first node that starts with it replaces that fingerprint with its own, once:
nodes with the new key then start, any other refuses again. Remove the setting once every node runs the new key,
and give clients the repositories' new public keys
([apt](../formats/apt.md), [RPM](../formats/rpm.md)). apk signing keys are stored, not derived: they are re-wrapped
like the other secrets and do not change.

## Steps

**Upgrade first, rotate in a later roll.** The first node of a version with key rotation records the cluster's
derivation fingerprint without anything to compare it with, so finish the upgrade to such a version with the
current keys, and only then start rotating.

Back up the old key first: database backups taken before the rotation still need it, and so do blobs the old
values were stored in, until garbage collection removes them.

1. **Generate the new key**: `openssl rand -base64 32`. Store it where the current key is (a Kubernetes secret,
   Azure Key Vault, a file).

2. **Add the new key as a previous key and roll the nodes.** On every node, keep `secrets.key` and add the new key
    to `secrets.previousKeys`, then restart the nodes one at a time. Every node can now open values sealed with
    the new key, before any node seals with it.

    ```yaml
    secrets:
      key: keyvault:https://example-vault.vault.azure.net/secrets/stashyard-secrets-key       # the old key
      previousKeys:
        - keyvault:https://example-vault.vault.azure.net/secrets/stashyard-secrets-key-2   # the new key
    ```

    With environment variables: `STASHYARD_SECRETS_PREVIOUS_KEYS` (comma-separated, or
    `STASHYARD_SECRETS_PREVIOUS_KEYS_FILE` naming a file with one key per line).

3. **Make the new key current and roll the nodes again.** Swap the two keys, and set `secrets.derivationKey` to the
    old key's derivation key (see [Derived keys](#derived-keys)). Each node logs its keys' IDs at startup
    (`secrets master keys`).

    ```yaml
    secrets:
      key: keyvault:https://example-vault.vault.azure.net/secrets/stashyard-secrets-key-2      # the new key
      previousKeys:
        - keyvault:https://example-vault.vault.azure.net/secrets/stashyard-secrets-key     # the old key
      derivationKey: keyvault:https://example-vault.vault.azure.net/secrets/stashyard-derivation-key
    ```

4. **Run the rewrap**, on any machine with the node configuration (a node's container will do), while the nodes
    serve traffic:

    ```sh
    stashyard admin rewrap
    ```

    It re-wraps every stored value in batches of 100 rows (`-batch-size`), each batch in its own transaction, and
    prints a summary per kind of secret. It is idempotent and resumable: if it stops (a failover, Ctrl-C), run it
    again and it carries on with what is left. Runs on several machines at once take turns under a cluster-wide
    lock, and a value changed by a user meanwhile is left as written (writes always use the current key). Values
    it cannot re-wrap (sealed with a key that is not configured, or unreadable) are listed, and the command exits
    with status 1 after re-wrapping the others.

5. **Check that nothing needs the old key.** `stashyard admin rewrap -dry-run` must show nothing on other keys and
    nothing unreadable, and end with "No stored secret needs a previous key". On every node,
    `stashyard_secrets_on_old_keys{key_id="<old key ID>"}` and `stashyard_secrets_unreadable` must read 0
    ([Observability](../observability.md#secrets)); nodes refresh them about every 5 minutes. A value that cannot
    be read (a sealed file whose blob storage could not return) may need any key: find out why before going on.

6. **Remove the old key** from `previousKeys` and roll the nodes again. Keep `derivationKey`.

Steps 2 and 3 can be one roll if a short window of errors is acceptable: while it is under way, a node that has not
restarted yet cannot open a secret that a restarted node stored with the new key (a password changed, a webhook
created).

## A node that lacks a key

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
