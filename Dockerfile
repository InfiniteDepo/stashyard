# SPDX-License-Identifier: Apache-2.0
# Multi-arch build: docker buildx build --platform linux/amd64,linux/arm64 .
#
# One Dockerfile for every image, so they cannot drift: the release image (GoReleaser, from the release binaries:
# STASHYARD_BINARY=release) and CI's (Trivy built once per run: TRIVY_BINARY=context). Stages a build does not use
# are skipped, with their files.
ARG STASHYARD_BINARY=source TRIVY_BINARY=source

# The web portal: static files, embedded in the binary by internal/portal.
FROM --platform=$BUILDPLATFORM node:22-bookworm-slim AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN mkdir -p ../internal/portal/dist && npm run build

FROM --platform=$BUILDPLATFORM golang:1.27.5 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web /src/internal/portal/dist ./internal/portal/dist
ARG TARGETOS TARGETARCH VERSION=dev COMMIT=unknown DATE=unknown
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
      -ldflags "-s -w \
        -X github.com/infinitedepo/stashyard/internal/buildinfo.Version=${VERSION} \
        -X github.com/infinitedepo/stashyard/internal/buildinfo.Commit=${COMMIT} \
        -X github.com/infinitedepo/stashyard/internal/buildinfo.Date=${DATE}" \
      -o /out/stashyard ./cmd/stashyard

# Trivy (Apache-2.0) scans container images before their manifests are first served (docs/vulnerabilities.md).
# 2026-12-16: built from source, from Trivy's main branch on purpose (the user's choice), so the image always gets
# Trivy's latest code; Aqua's release binary (0.77.0) was built with Go 1.27.4 and golang.org/x/net v0.62.0. Built
# from source until an official release is built with Go >=1.27.5 / x/net >=0.64.0; then copy from aquasec/trivy
# again. The CI "Container image" scan catches any vulnerable dependency their main picks up. TRIVY_REF pins a
# branch, tag or commit if ever needed. The commit built is in /usr/local/share/trivy/COMMIT and in its version
# (git describe, e.g. 0.77.0-30-gcad0835). deploy/trivy/build.sh builds it, here and in CI.
FROM --platform=$BUILDPLATFORM golang:1.27.5 AS trivy-source
ARG TRIVY_REF=main
# BuildKit resolves the ref on every build, so a new commit on Trivy's main is picked up, not a cached clone.
ADD --keep-git-dir=true https://github.com/aquasecurity/trivy.git#${TRIVY_REF} /src/trivy
ARG TARGETOS TARGETARCH
RUN --mount=type=bind,source=deploy/trivy/build.sh,target=/build-trivy.sh \
    --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    GOOS=$TARGETOS GOARCH=$TARGETARCH sh /build-trivy.sh /src/trivy /out

# Trivy built beforehand, in .trivy/ of the build context (trivy and COMMIT): CI builds it once per run, in the
# "trivy" job, for every job that builds the image (TRIVY_BINARY=context).
FROM scratch AS trivy-context
COPY .trivy/trivy .trivy/COMMIT /out/

FROM trivy-${TRIVY_BINARY} AS trivy
# Only Trivy's files, to build it alone: docker buildx build --target trivy-out --output type=local,dest=.trivy .
FROM scratch AS trivy-out
COPY --from=trivy /out/ /

# The Stashyard binary: built above (STASHYARD_BINARY=source), or the release binary GoReleaser puts at
# <os>/<arch>/stashyard in the build context (STASHYARD_BINARY=release, .goreleaser.yaml).
FROM scratch AS stashyard-source
COPY --from=build /out/stashyard /stashyard
FROM scratch AS stashyard-release
ARG TARGETPLATFORM
COPY $TARGETPLATFORM/stashyard /stashyard
FROM stashyard-${STASHYARD_BINARY} AS stashyard

# Minimal, non-root runtime: no shell, no package manager.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=stashyard /stashyard /usr/local/bin/stashyard
COPY --from=trivy /out/trivy /usr/local/bin/trivy
COPY --from=trivy /out/COMMIT /usr/local/share/trivy/COMMIT
ENV STASHYARD_TRIVY_PATH=/usr/local/bin/trivy \
    STASHYARD_TRIVY_CACHE_DIR=/home/nonroot/.cache/trivy
USER nonroot:nonroot
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=5s --retries=3 CMD ["/usr/local/bin/stashyard", "health"]
ENTRYPOINT ["/usr/local/bin/stashyard"]
CMD ["serve"]
