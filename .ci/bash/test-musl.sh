#!/usr/bin/env bash
# cargo make ci-test-musl (run by CI and locally, Linux only)
#
# the release's Linux binaries are static musl ones: the tests on that target,
# then the binary must have no dynamic dependency at all. aws-lc-sys (rustls)
# is C, built with musl-gcc (musl-tools); its cmake probe wants a C++ compiler
# too, none is built
set -euo pipefail
group() { if [ -n "${GITHUB_ACTIONS:-}" ]; then echo "::group::$*"; else echo "==> $*"; fi; }
endgroup() { if [ -n "${GITHUB_ACTIONS:-}" ]; then echo "::endgroup::"; fi; }

target=$(uname -m)-unknown-linux-musl
export "CC_${target//-/_}=musl-gcc" "CXX_${target//-/_}=musl-gcc"

command -v musl-gcc > /dev/null || { echo "error: musl-gcc not found (apt-get install musl-tools)" >&2; exit 1; }
grep -qx "$target" < <(rustup target list --installed) \
  || { echo "error: rustup target add $target" >&2; exit 1; }

group "tests on $target"
cargo test --locked --target "$target"
endgroup

group "static release binary"
cargo build --locked --release --target "$target"
.ci/bash/check-linkage.sh "target/$target/release/bpf_explorer" "$target"
endgroup
