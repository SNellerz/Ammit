# syntax=docker/dockerfile:1

# ---- build stage ----
# CGO is disabled so the binary is fully static and can run in a scratch image
# on any distribution / architecture.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
WORKDIR /src

# No third-party deps, so the build context is just the module file + source
# (see .dockerignore).
COPY . .

# Build a stripped, static binary. -trimpath keeps paths reproducible.
# TARGETOS/TARGETARCH are set automatically by buildx for multi-arch builds.
ARG TARGETOS=linux
ARG TARGETARCH=amd64
ARG VERSION=dev
ARG COMMIT=unknown
ARG BUILD_DATE=unknown
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.build_date=${BUILD_DATE}" \
    -o /out/ammit ./cmd/ammit

# ---- Trivy-enabled runtime stage ----
# This target deliberately uses an explicit Trivy release tag rather than
# floating "latest". It keeps Trivy on PATH while ammit remains non-root.
FROM aquasec/trivy:0.67.2@sha256:e2b22eac59c02003d8749f5b8d9bd073b62e30fefaef5b7c8371204e0a4b0c08 AS ammit-trivy

LABEL org.opencontainers.image.title="ammit-trivy" \
      org.opencontainers.image.description="ammit with the Trivy CLI for --cve image scans." \
      org.opencontainers.image.source="https://github.com/SNellerz/Ammit" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY --from=build /out/ammit /ammit

ENV TRIVY_CACHE_DIR=/tmp/trivy-cache
USER 65532:65532

ENTRYPOINT ["/ammit"]
CMD ["--help"]

# ---- runtime stage ----
# Keep scratch as the last/default target so `docker build .` remains minimal.
FROM scratch AS ammit

LABEL org.opencontainers.image.title="ammit" \
      org.opencontainers.image.description="Weigh every container. Devour the unworthy. Lightweight container diagnostics and security CLI." \
      org.opencontainers.image.source="https://github.com/SNellerz/Ammit" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY --from=build /out/ammit /ammit
# Root certificates for https:// and tcp:// daemons without a private CA.
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/

USER 65532:65532

# The binary talks to the Docker socket, which you bind-mount at runtime.
ENTRYPOINT ["/ammit"]
CMD ["--help"]
