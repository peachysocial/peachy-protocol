# syntax=docker/dockerfile:1
# SPDX-License-Identifier: MIT
#
# The reference auditor's image. Build it from source at a commit you have
# read, with the workspace directory (mls/) as the context:
#
#   docker buildx build -f keytrans-auditor/Dockerfile \
#     --build-arg SOURCE_COMMIT="$(git rev-parse HEAD)" \
#     --build-arg SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)" \
#     --output type=docker,name=peachy-kt-auditor,rewrite-timestamp=true .
#
# One commit gives one image digest: both base images are pinned by digest,
# the build is --locked to the workspace's lockfile, source paths are
# remapped, and SOURCE_DATE_EPOCH (with rewrite-timestamp) sets every
# timestamp. The binary states the commit it was built from in head.json.
#
# It runs as the image's unprivileged user (uid 65532): mount the
# configuration, key, token, state and publish directories so that user can
# read them, and write the last three. The key's directory, not the key file
# alone, is mounted writable: it keeps the key's `.signed` marker, and `run`
# refuses to start without it. Exit code 2 is a failed check: the
# evidence is in the state directory, and the container must not be
# restarted past it. Never give it a restart policy that ignores the exit
# code (`unless-stopped`, `always`); `on-failure` restarts after a 2 too.

FROM rust:1.98.1-slim-trixie@sha256:4cd829461bd5c4d511c32e269da9cb8929223b666519d8004e35fc8d1d771ab7 AS build
ARG SOURCE_COMMIT=unknown
ARG SOURCE_DATE_EPOCH=0
ENV SOURCE_COMMIT=${SOURCE_COMMIT} \
    SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH} \
    CARGO_INCREMENTAL=0 \
    RUSTFLAGS="--remap-path-prefix=/src=/build --remap-path-prefix=/usr/local/cargo=/cargo"
WORKDIR /src
COPY . .
RUN cargo build --locked --release -p peachy-kt-auditor \
 && install -m 0755 target/release/peachy-kt-auditor /peachy-kt-auditor

FROM gcr.io/distroless/cc-debian13:nonroot@sha256:cb87acc574abe719b6e5c547384defa2f7b1f24af9605d3f618cf852495d8be2
COPY --from=build /peachy-kt-auditor /usr/local/bin/peachy-kt-auditor
USER nonroot
ENTRYPOINT ["/usr/local/bin/peachy-kt-auditor"]
