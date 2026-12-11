#!/bin/sh
# Run cargo inside the rust:1 container (this host has no C toolchain).
# Only the workspace is mounted; the cargo registry lives in a named volume.
exec docker run --rm -v "$(cd "$(dirname "$0")/.." && pwd)":/work -w /work \
  -v ftmcp-cargo:/usr/local/cargo/registry -e CARGO_TARGET_DIR=/work/target-docker \
  rust:1 cargo "$@"
