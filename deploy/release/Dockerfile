# SPDX-License-Identifier: Apache-2.0
# The release image, built by GoReleaser (.goreleaser.yaml) from the release binaries: GoReleaser puts each
# platform's binary at <os>/<arch>/stashyard in the build context. The runtime matches the main Dockerfile.

# Trivy (Apache-2.0) scans container images before their manifests are first served (docs/vulnerabilities.md).
FROM aquasec/trivy:0.77.0 AS trivy

FROM gcr.io/distroless/static-debian12:nonroot
ARG TARGETPLATFORM
COPY $TARGETPLATFORM/stashyard /usr/local/bin/stashyard
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
ENV STASHYARD_TRIVY_PATH=/usr/local/bin/trivy \
    STASHYARD_TRIVY_CACHE_DIR=/home/nonroot/.cache/trivy
USER nonroot:nonroot
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=5s --retries=3 CMD ["/usr/local/bin/stashyard", "health"]
ENTRYPOINT ["/usr/local/bin/stashyard"]
CMD ["serve"]
