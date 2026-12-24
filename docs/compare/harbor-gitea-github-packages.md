---
title: "Stashyard vs Harbor, Gitea and GitHub Packages"
description: "Stashyard compared with Harbor, Gitea's package registry and GitHub Packages: formats, proxy caching, HA, SSO, replication, vulnerability blocking and cost."
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# Stashyard vs Harbor, Gitea packages and GitHub Packages

Stashyard is a free, Apache-2.0, self-hosted universal artifact repository: it proxies and caches public
registries and hosts private packages in 28 formats, with high availability and vulnerability blocking included.
Harbor, Gitea's package registry and GitHub Packages overlap with parts of that. This page compares them honestly,
with sources, so you can pick the right tool or combine them.

!!! note "Sources"
    Claims about Harbor, Gitea and GitHub Packages are as of December 2026, per their public docs listed under
    [Sources](#sources). Check their docs before you decide. Claims about Stashyard link to its documentation.

## Feature comparison

| | Stashyard | Harbor | Gitea packages | GitHub Packages |
| --- | --- | --- | --- | --- |
| What it is | Universal artifact repository | "An open source registry that secures artifacts with policies and role-based access control", a CNCF Graduated project [^harbor] | The package registry built into Gitea, a self-hosted Git service [^gitea] [^gitea-repo] | GitHub's package hosting service [^ghp] |
| Licence and cost | Apache-2.0, free | Apache 2.0, free [^harbor-repo] | MIT, free [^gitea-repo] | "Free for public packages"; private packages get plan-based free storage and transfer [^ghp] |
| Self-hosted | Yes | Yes | Yes | On GitHub Enterprise Server 3.0 or later, with external blob storage (S3, Azure Blob or MinIO) [^ghes] |
| Formats | 25: container images and language, OS and ML packages ([feature matrix](https://github.com/InfiniteDepo/stashyard#feature-matrix)) | "Container images and other OCI artifacts", including Helm charts [^harbor-repo] | 23 package types, from Alpine and Cargo to Swift, Terraform and Vagrant [^gitea] | npm, RubyGems, Maven, Gradle, NuGet and the Container registry (Docker and OCI images) [^ghp] |
| Proxy cache of public registries | Every format (remote repositories) | Container registries: Docker Hub, Quay, GitHub Container Registry, ECR, ACR, GCR, other Harbors and more [^harbor-proxy] | Not described in its packages docs: check their docs [^gitea] | Not described in its introduction: check their docs [^ghp] |
| Aggregated (virtual) repositories | Yes | Check their docs | Check their docs | Check their docs |
| High availability | Stateless nodes on PostgreSQL ([HA](../ha.md)) | A Helm deployment on Kubernetes "to make it highly available", with a highly available PostgreSQL and Redis that Harbor does not provide [^harbor-ha] | Check their docs | On GitHub Enterprise Server, packages "does not currently support clustering" [^ghes] |
| SSO | OIDC, SAML, GitHub, LDAP/AD, SCIM ([configuration](../configuration.md#single-sign-on)) | LDAP/AD and OIDC [^harbor-repo] | LDAP, OAuth2 and OpenID Connect, SMTP, PAM, SSPI (SPNEGO) and reverse-proxy headers; SAML is not listed [^gitea-auth] | GitHub.com: SAML single sign-on for organizations "must use GitHub Enterprise Cloud" [^gh-saml]; GitHub Enterprise Server: SAML, CAS or LDAP for the instance [^ghes-auth] |
| Replication | Local repositories to other sites ([replication](../replication.md)) | "Policy based replication" of images and charts between registries [^harbor-repo] | Check their docs | Check their docs |
| Vulnerability blocking | OSV for language and OS packages, Trivy for images, malicious package blocking ([vulnerability gate](../vulnerabilities.md)) | Trivy scans [^harbor-scan]; a project can stop images at or above a severity from being pulled [^harbor-project] | Check their docs | Check their docs |

## Where they are stronger

- **Harbor** is a CNCF Graduated project [^harbor] focused on containers: if all you store is container images and
  OCI artifacts, it is a dedicated choice, with a project-level policy that stops vulnerable images
  from being pulled [^harbor-project] and replication across many registry products [^harbor-repo].
- **Gitea** gives you Git hosting and a package registry for 23 package types in one lightweight service
  [^gitea] [^gitea-repo]. If your code already lives in Gitea and you only publish your own packages, a separate
  repository may be more than you need.
- **GitHub Packages** is part of GitHub: nothing to run, and free for public packages [^ghp]. For open source
  projects that publish to it from GitHub, it is the simplest option.

## Where Stashyard is stronger

- **One place for every format.** Container images, language packages, OS packages, Helm charts, Terraform, Hugging
  Face models and generic files, each with local, remote and virtual repositories.
- **A caching proxy for everything.** Remote repositories cache npmjs, PyPI, Maven Central, Docker Hub and the other
  public registries, so builds keep working when an upstream is slow, rate-limited or down.
- **Supply-chain policy across formats.** One vulnerability, licence, minimum-age and malware policy applies to
  npm, PyPI, Maven and the others as well as to images ([vulnerability gate](../vulnerabilities.md)).
- **Built for high availability** from the start: any number of stateless nodes ([HA](../ha.md)).

## Using them together

Stashyard can sit in front of them: a remote repository can proxy a Harbor project or the GitHub container registry
(`https://ghcr.io`), or any registry that speaks the format's protocol, with credentials, and a virtual repository
can merge it with the public upstreams.
See [Docker and OCI images](../formats/docker.md) for registry remotes.

## Trademarks

JFrog and Artifactory are trademarks of JFrog Ltd.; Sonatype and Nexus are trademarks of Sonatype, Inc.; Harbor is a trademark of The Linux Foundation; Gitea and GitHub are trademarks of their respective owners. They are used here only to identify those products; Stashyard is not affiliated with or endorsed by them.

## Sources

[^harbor]: Harbor, <https://goharbor.io/>, read December 2026.
[^harbor-repo]: Harbor on GitHub, <https://github.com/goharbor/harbor>, read December 2026.
[^harbor-proxy]: Harbor, configure a proxy cache, <https://goharbor.io/docs/main/administration/configure-proxy-cache/>, read December 2026.
[^harbor-scan]: Harbor, vulnerability scanning, <https://goharbor.io/docs/main/administration/vulnerability-scanning/>, read December 2026.
[^harbor-project]: Harbor, project configuration, <https://goharbor.io/docs/main/working-with-projects/project-configuration/>, read December 2026.
[^harbor-ha]: Harbor, deploying Harbor with high availability via Helm, <https://goharbor.io/docs/main/install-config/harbor-ha-helm/>, read December 2026.
[^gitea-auth]: Gitea, authentication, <https://docs.gitea.com/usage/authentication>, read December 2026.
[^gh-saml]: GitHub Docs, about identity and access management with SAML single sign-on, <https://docs.github.com/en/enterprise-cloud@latest/organizations/managing-saml-single-sign-on-for-your-organization/about-identity-and-access-management-with-saml-single-sign-on>, read December 2026.
[^ghes-auth]: GitHub Docs, about identity and access management (GitHub Enterprise Server), <https://docs.github.com/en/enterprise-server@latest/admin/managing-iam/understanding-iam-for-enterprises/about-identity-and-access-management>, read December 2026.
[^gitea]: Gitea, package registry overview, <https://docs.gitea.com/usage/packages/overview>, read December 2026.
[^gitea-repo]: Gitea on GitHub, <https://github.com/go-gitea/gitea>, read December 2026.
[^ghp]: GitHub Docs, introduction to GitHub Packages, <https://docs.github.com/en/packages/learn-github-packages/introduction-to-github-packages>, read December 2026.
[^ghes]: GitHub Docs, getting started with GitHub Packages for your enterprise, <https://docs.github.com/en/enterprise-server@latest/admin/packages/getting-started-with-github-packages-for-your-enterprise>, read December 2026.
