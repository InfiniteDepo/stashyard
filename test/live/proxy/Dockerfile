# SPDX-License-Identifier: Apache-2.0
FROM golang:1.27.5 AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY test/live/proxy ./test/live/proxy
RUN CGO_ENABLED=0 go build -o /out/proxy ./test/live/proxy

FROM gcr.io/distroless/static-debian12
COPY --from=build /out/proxy /proxy
ENTRYPOINT ["/proxy"]
