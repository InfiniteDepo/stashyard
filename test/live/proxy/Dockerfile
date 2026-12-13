# SPDX-License-Identifier: Apache-2.0
FROM golang:1.27.5@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY test/live/proxy ./test/live/proxy
RUN CGO_ENABLED=0 go build -o /out/proxy ./test/live/proxy

FROM gcr.io/distroless/static-debian12:latest@sha256:d75cdd72874d4790092fcb1b058493ecf6bb5bf2b2b897045b00ff01d91843f2
COPY --from=build /out/proxy /proxy
ENTRYPOINT ["/proxy"]
