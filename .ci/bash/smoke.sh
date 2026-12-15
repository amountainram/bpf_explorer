#!/usr/bin/env bash
# cargo make ci-smoke (run by CI and locally, Linux and macOS)
#
# the binary as users run it, offline, with an empty cache of its own: it
# parses, prints data on stdout only, reports usage errors on stderr with exit
# 2, prints its completion scripts, completes from the cache without GitHub,
# and needs no library beyond the OS' own. Everything that reads the kernel
# sources needs GitHub: the unit tests cover the parsing with fixtures.
set -euo pipefail
group() { if [ -n "${GITHUB_ACTIONS:-}" ]; then echo "::group::$*"; else echo "==> $*"; fi; }
endgroup() { if [ -n "${GITHUB_ACTIONS:-}" ]; then echo "::endgroup::"; fi; }
fail() { echo "error: $*" >&2; exit 1; }

group "build"
cargo build --locked --release
endgroup

bin=target/release/bpf_explorer
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
# the cache: XDG on Linux, HOME/Library/Caches on macOS
export XDG_CACHE_HOME="$out/cache" HOME="$out/home"
mkdir -p "$HOME"
unset BPF_EXPLORER_REF BPF_EXPLORER_ARCH BPF_EXPLORER_LOG GITHUB_TOKEN GH_TOKEN

# expect <code> <stdout: empty|data> <command...>
expect() {
  local code=$1 stdout=$2 got
  shift 2
  set +e
  "$@" > "$out/stdout" 2> "$out/stderr"
  got=$?
  set -e
  [ "$got" -eq "$code" ] || { cat "$out/stderr" >&2; fail "$*: exit $got, expected $code"; }
  case "$stdout" in
    empty) [ ! -s "$out/stdout" ] || fail "$*: stdout is not empty" ;;
    data) [ -s "$out/stdout" ] || fail "$*: nothing on stdout" ;;
  esac
  if [ "$code" -ne 0 ]; then
    grep -q '^error:' "$out/stderr" || fail "$*: no error: on stderr"
  fi
}

group "commands"
expect 0 data "$bin" --help
expect 0 data "$bin" --version
grep -qx "bpf_explorer $(cargo metadata --no-deps --format-version 1 | sed -n 's/.*"name":"bpf_explorer","version":"\([^"]*\)".*/\1/p')" "$out/stdout" \
  || fail "--version is not Cargo.toml's: $(cat "$out/stdout")"
expect 0 data "$bin" doc ls
expect 0 data "$bin" doc ls -o json
grep -q '"name": "lsm"' "$out/stdout" || fail "doc ls -o json: no lsm type"
grep -q '"name": "struct_ops"' "$out/stdout" || fail "doc ls -o json: no struct_ops type"
expect 0 data "$bin" -q doc ls lsm -o markdown
endgroup

group "usage errors"
expect 2 empty "$bin" doc lsm
expect 2 empty "$bin" -o svg doc ls
expect 2 empty "$bin" doc ls -d
expect 2 empty "$bin" doc struct_ops
expect 2 empty "$bin" doc ls --type fn
expect 2 empty "$bin" drift lsm
expect 2 empty "$bin" drift nope file_open
expect 2 empty "$bin" completions script fish
endgroup

group "completion"
expect 0 data "$bin" completions script bash
grep -q 'complete .*bpf_explorer' "$out/stdout" || fail "bash script: no complete line"
expect 0 data "$bin" completions script zsh
grep -q '^#compdef bpf_explorer' "$out/stdout" || fail "zsh script: no #compdef"
expect 0 data "$bin" completions complete --index 2 -- bpf_explorer doc ""
grep -q '^avail' "$out/stdout" || fail "doc <TAB>: no avail"
# nothing cached: a message, no GitHub
expect 0 data "$bin" completions complete --index 3 -- bpf_explorer doc lsm ""
grep -q '^#no LSM hooks cached' "$out/stdout" || fail "doc lsm <TAB>: no message"
expect 0 data "$bin" completions complete --index 3 -- bpf_explorer doc prog ""
grep -q '^#no program types cached' "$out/stdout" || fail "doc prog <TAB>: no message"
endgroup

group "linkage"
.ci/bash/check-linkage.sh "$bin" "$(rustc -vV | sed -n 's/^host: //p')"
endgroup
