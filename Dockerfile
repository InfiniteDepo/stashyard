# SPDX-License-Identifier: Apache-2.0
# Multi-arch build: docker buildx build --platform linux/amd64,linux/arm64 .
FROM --platform=$BUILDPLATFORM golang:1.27.5 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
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
