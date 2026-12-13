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

## Supported versions

Until 1.0, only the latest minor release receives security fixes. From 1.0, the latest two minor releases do.

## Verifying releases

Every release is built by `.github/workflows/release.yml` on GitHub Actions and signed with cosign keyless
signing, which ties each signature to that workflow, with no long-lived keys. Replace `<owner>` with the
repository's owner and `vX.Y.Z` with the version.

The archives: `checksums.txt` lists the SHA-256 of every archive and its SBOM, and is signed.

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
