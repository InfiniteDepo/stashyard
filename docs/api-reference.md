---
title: "REST API reference"
description: "Every Stashyard REST API endpoint, generated from api/openapi.yaml at build time: repositories, artifacts, users, permissions, tokens, scans and replication."
---
# API reference

This page is generated from [`api/openapi.yaml`](https://github.com/InfiniteDepo/stashyard/blob/main/api/openapi.yaml)
each time the documentation site is built, so it always matches the spec in the repository. For authentication and
the command line, see the [REST API overview](api.md).

Each operation lists the security schemes it accepts (`bearer`, `basic`, `session`) among its input parameters.
Send one of them, not all. Operations that list none of them, such as the sign-in endpoints, need no credentials.

[OAD(../api/openapi.yaml)]
