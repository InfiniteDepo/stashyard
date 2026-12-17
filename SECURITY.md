# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub: on the repository's **Security** tab, choose
**Report a vulnerability** (GitHub's private vulnerability reporting). The report is visible only to the
maintainers, and we work on the fix and the advisory with you there. Do not open a public issue, pull request or
discussion for a vulnerability.

Include what you can of:

- the affected version (`stashyard version`) and how it is deployed;
- the steps to reproduce, or a proof of concept;
- the impact as you see it (for example, which permission check is bypassed).

We aim to acknowledge a report within three working days and to agree on a disclosure date with you. Fixes are
released as a patch version with a GitHub security advisory and a CVE where one applies; we credit reporters who
want to be credited.

## Our own dependencies

Every pull request, `main` and a nightly run check our dependencies for known vulnerabilities: govulncheck for the
Go module (failing on vulnerabilities our code reaches) and pip-audit for the Python tooling, besides a Trivy scan
of the container image. Exceptions are reviewed and expire; see "Known vulnerabilities in our dependencies" in
[CONTRIBUTING.md](CONTRIBUTING.md).

## Denial-of-service protection

Each node limits connections, slow transfers, password sign-ins and, optionally, request rates per client address,
as described in [Denial-of-service protection](docs/configuration.md#denial-of-service-protection). These limits are
per node: a public deployment should also rate-limit at its load balancer or proxy.

Successful password checks are remembered for a few minutes (`auth.passwordChecks.cacheTTL`), so Basic
authentication on every request does not cost bcrypt each time. Only an HMAC of the credentials under a per-process
random key is kept, in memory; failed checks are never kept, and every use re-reads the user, so disabling a user or
changing their password applies at once. For LDAP users an entry lasts at most a minute, so a change in the
directory applies within a minute.

## Supported versions

Releases use calendar versions, `vYYYY.M.N` ([docs/releasing.md](docs/releasing.md)). Security fixes go into the
latest release only, as a new patch release (`v2026.12.1` after `v2026.12.0`) or the next month's release.

## Verifying releases

Every release is built by `.github/workflows/release.yml` on GitHub Actions and signed with cosign keyless
signing, which ties each signature to that workflow, with no long-lived keys. Replace `<owner>` with the
repository's owner, `vX.Y.Z` with the version (such as `v2026.12.0`) and `X.Y.Z` with it without the `v`.

The archives: `checksums.txt` lists the SHA-256 of every archive and its SBOM, and of the Helm chart, and is signed.

```sh
cosign verify-blob checksums.txt --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github.com/<owner>/stashyard/.github/workflows/release.yml@refs/(tags/v|heads/main$)' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum --ignore-missing -c checksums.txt
```

The container image (`ghcr.io/<owner>/stashyard`):

```sh
cosign verify ghcr.io/<owner>/stashyard:vX.Y.Z \
  --certificate-identity-regexp '^https://github.com/<owner>/stashyard/.github/workflows/release.yml@refs/(tags/v|heads/main$)' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

SLSA build provenance for the archives and the image is recorded as GitHub artifact attestations:

```sh
gh attestation verify stashyard_X.Y.Z_linux_amd64.tar.gz --repo <owner>/stashyard
gh attestation verify oci://ghcr.io/<owner>/stashyard:vX.Y.Z --repo <owner>/stashyard
```

Each archive has an SPDX SBOM next to it (`<archive>.sbom.json`), and the image carries an SBOM attestation.
