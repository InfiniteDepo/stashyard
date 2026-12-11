# SPDX-License-Identifier: Apache-2.0
FROM golang:1.27.5 AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY test/fakeupstream ./test/fakeupstream
RUN CGO_ENABLED=0 go build -o /out/fakeupstream ./test/fakeupstream

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/fakeupstream /fakeupstream
ENTRYPOINT ["/fakeupstream"]
