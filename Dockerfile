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

# Minimal, non-root runtime: no shell, no package manager.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/stashyard /usr/local/bin/stashyard
USER nonroot:nonroot
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=5s --retries=3 CMD ["/usr/local/bin/stashyard", "health"]
ENTRYPOINT ["/usr/local/bin/stashyard"]
CMD ["serve"]
