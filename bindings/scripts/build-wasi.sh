#!/bin/sh
# Builds the C-ABI WebAssembly module (crates/strig-wasi) and places it where the Go and JVM
# bindings read it:
#   bindings/jvm/wasm/strig.wasm       the jar resource (ignored by git, built in CI)
#   bindings/go/strig.wasm.gz          the go:embed file (committed: a Go module is its own tag)
#   bindings/go/strig.wasm.stamp       hash of the sources the committed module was built from
#
# sh bindings/scripts/build-wasi.sh          build and refresh everything
# sh bindings/scripts/build-wasi.sh jvm      build and refresh only the jar resource (CI)
# sh bindings/scripts/build-wasi.sh check    fail if the committed Go module is older than its sources
# sh bindings/scripts/build-wasi.sh verify   rebuild and fail if the committed Go module is not byte-identical
#                                            to what the sources produce (CI and release run this)
#
# The build is reproducible across machines: absolute paths of the checkout, of CARGO_HOME and of the
# toolchain sysroot are remapped, and the committed module is built with the toolchain pinned in
# WASI_TOOLCHAIN (the same version CI and the release workflow install).
set -eu
cd "$(dirname "$0")/../.."

stamp() {
  git ls-files crates/strig crates/strig-node/src crates/strig-wasi Cargo.lock \
    | LC_ALL=C sort | xargs cat | sha256sum | cut -d' ' -f1
}

mode="${1:-all}"

# Keep in sync with the toolchain of the go, jvm and wasi jobs in .github/workflows.
WASI_TOOLCHAIN=1.99.0

# rustc applies the last matching --remap-path-prefix, so the general rules come first. A toolchain with the
# rust-src component reports the standard library under its sysroot, while one without it reports /rustc/<hash>:
# both are mapped to the second form.
reproducible_flags() {
  sysroot="$(rustc --print sysroot)"
  commit="$(rustc -vV | sed -n 's/^commit-hash: //p')"
  printf '%s' \
    "--remap-path-prefix=$HOME=/home" \
    " --remap-path-prefix=$(pwd)=/strig" \
    " --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo" \
    " --remap-path-prefix=$sysroot=/rustc-sysroot" \
    " --remap-path-prefix=$sysroot/lib/rustlib/src/rust=/rustc/$commit"
}

build() {
  if [ "$mode" != jvm ] && ! rustc --version | grep -q "^rustc $WASI_TOOLCHAIN "; then
    echo "the committed Go module is built with rustc $WASI_TOOLCHAIN, found: $(rustc --version)" >&2
    exit 1
  fi
  RUSTFLAGS="$(reproducible_flags)" cargo build -p strig-wasi --target wasm32-unknown-unknown --release --locked
}

if [ "$mode" = check ]; then
  if [ "$(stamp)" != "$(cat bindings/go/strig.wasm.stamp)" ]; then
    echo "bindings/go/strig.wasm.gz was built from older sources: run sh bindings/scripts/build-wasi.sh and commit" >&2
    exit 1
  fi
  exit 0
fi

build
wasm="${CARGO_TARGET_DIR:-target}/wasm32-unknown-unknown/release/strig_wasi.wasm"

if [ "$mode" = verify ]; then
  gzip -dc bindings/go/strig.wasm.gz > "$wasm.committed"
  if ! cmp -s "$wasm.committed" "$wasm"; then
    echo "committed: $(wc -c < "$wasm.committed") bytes, built: $(wc -c < "$wasm") bytes" >&2
    strings -a "$wasm.committed" > "$wasm.committed.txt"
    strings -a "$wasm" > "$wasm.txt"
    diff "$wasm.committed.txt" "$wasm.txt" | head -40 >&2 || true
    echo "bindings/go/strig.wasm.gz is not what the sources build: run sh bindings/scripts/build-wasi.sh and commit" >&2
    exit 1
  fi
  exit 0
fi

mkdir -p bindings/jvm/wasm
cp "$wasm" bindings/jvm/wasm/strig.wasm

if [ "$mode" = all ]; then
  gzip -9 -n -c "$wasm" > bindings/go/strig.wasm.gz
  stamp > bindings/go/strig.wasm.stamp
fi
