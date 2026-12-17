# SPDX-License-Identifier: Apache-2.0
# Multi-arch build: docker buildx build --platform linux/amd64,linux/arm64 .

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
# (git describe, e.g. 0.77.0-30-gcad0835).
FROM --platform=$BUILDPLATFORM golang:1.27.5 AS trivy
ARG TRIVY_REF=main
# Busts the layer cache when Trivy's main moves, so each build clones the current main.
ADD https://api.github.com/repos/aquasecurity/trivy/git/refs/heads/main /tmp/trivy-main.json
# A treeless clone: every commit and tag (for git describe), and only the trees and files of the commit built.
RUN git clone --quiet --filter=tree:0 --no-checkout https://github.com/aquasecurity/trivy /src/trivy \
 && git -C /src/trivy checkout --quiet "$TRIVY_REF"
WORKDIR /src/trivy
# Go 1.27.5 only: never download a newer toolchain their go.mod might ask for.
ENV GOTOOLCHAIN=local
# Raise golang.org/x/net to the latest only if their go.mod has one older than v0.64.0.
RUN --mount=type=cache,target=/go/pkg/mod \
    have=$(go list -m -f '{{.Version}}' golang.org/x/net) \
 && if [ "$(printf '%s\nv0.64.0\n' "$have" | sort -V | head -n1)" != v0.64.0 ]; then \
      go get golang.org/x/net@latest && go mod tidy; \
    fi
ARG TARGETOS TARGETARCH
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    version=$(git describe --tags --always) \
 && mkdir -p /out \
 && git rev-parse HEAD > /out/COMMIT \
 && CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
      -ldflags "-s -w -X github.com/aquasecurity/trivy/pkg/version/app.ver=${version#v}" \
      -o /out/trivy ./cmd/trivy

# Minimal, non-root runtime: no shell, no package manager.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/stashyard /usr/local/bin/stashyard
COPY --from=trivy /out/trivy /usr/local/bin/trivy
COPY --from=trivy /out/COMMIT /usr/local/share/trivy/COMMIT
ENV STASHYARD_TRIVY_PATH=/usr/local/bin/trivy \
    STASHYARD_TRIVY_CACHE_DIR=/home/nonroot/.cache/trivy
USER nonroot:nonroot
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=5s --retries=3 CMD ["/usr/local/bin/stashyard", "health"]
ENTRYPOINT ["/usr/local/bin/stashyard"]
CMD ["serve"]
