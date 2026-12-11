# 0002. Apache-2.0, every feature open

- Status: accepted
- Date: 2026-12-10

## Context

Requirements §1.1: no paid tier and no features held back; HA, SSO, RBAC, scanning and policies are all open.
The repository was created with an MIT license; the requirements specify Apache-2.0.

## Decision

License the project under Apache-2.0 (`LICENSE`, plus a `NOTICE` file). There is a single build with no
edition flags, license keys or feature gating. Contributions are accepted under the DCO (`Signed-off-by`).
Source files carry an SPDX header: `// SPDX-License-Identifier: Apache-2.0`.

## Consequences

- Apache-2.0's explicit patent grant suits a project embedding Trivy and cloud SDKs (also Apache-2.0).
- Dependencies must be compatible with Apache-2.0; copyleft (GPL/AGPL) dependencies are not allowed in the binary.
- CI checks for the SPDX header (requirements §13, layer 1).
