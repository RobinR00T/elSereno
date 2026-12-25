# syntax=docker/dockerfile:1.7
# Stay in sync with go.mod (go 1.26.0 since the pgx 5.11 update;
# toolchain go1.26.12 since 2026-12-17, for GO-2026-7037, -7039, -7049,
# -7051 and -7052 in net/http and mime/multipart; 1.26.11 before, for
# GO-2026-6859) and the CI matrix. 1.26.12 on Alpine 3.24 is the library/golang tag
# that carries both the toolchain Go version AND a patched Alpine
# userland (the 1.26 patches moved off Alpine 3.22, whose newest 1.26
# tag is only 1.26.0).
# Tag and digest are literal, not build args: with a digest present
# docker ignores the tag, so an overridden arg would change nothing. The
# digest is the multi-arch index; bump both together (Dependabot does).
FROM golang:1.26.12-alpine3.24@sha256:331a6c8bb44067c328e5bf9b1dece056b1583432ece8f14fd160166c12fc98ef AS builder

WORKDIR /src

ENV CGO_ENABLED=0 \
    GOFLAGS=-mod=readonly

COPY go.mod go.sum* ./
RUN go mod download

COPY . .

ARG VERSION=dev
ARG COMMIT=none
ARG DATE=unknown

RUN go build -trimpath -buildvcs=false \
    -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.date=${DATE}" \
    -o /out/elsereno ./cmd/elsereno

# Runtime, distroless nonroot.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=builder /out/elsereno /usr/local/bin/elsereno
USER nonroot:nonroot
EXPOSE 8787
ENTRYPOINT ["/usr/local/bin/elsereno"]
CMD ["serve"]
