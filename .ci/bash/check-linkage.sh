#!/usr/bin/env bash
# check-linkage.sh <binary> <target>: fails when the binary needs a library a
# user may not have. TLS is rustls over aws-lc, built in, so it may only need
# the OS' own libraries:
# - linux musl: none, fully static
# - linux gnu: glibc's, all found
# - macOS: /usr/lib and /System/Library ones
# - Windows: System32 DLLs, release C runtime (the debug one is in Visual
#   Studio only)
set -euo pipefail

bin=$1
target=$2
fail() {
  if [ -n "${GITHUB_ACTIONS:-}" ]; then echo "::error::$bin: $*"; else echo "error: $bin: $*" >&2; fi
  exit 1
}
[ -f "$bin" ] || fail "missing"

case "$target" in
  *-linux-musl*)
    file "$bin"
    dynamic=$(readelf --dynamic --program-headers "$bin")
    # static-pie has a dynamic section, but neither of these
    if grep -q '(NEEDED)' <<< "$dynamic" || grep -q 'INTERP' <<< "$dynamic"; then
      readelf --dynamic "$bin"
      fail "not statically linked"
    fi
    ;;
  *-linux-gnu*)
    ldd "$bin"
    ! ldd "$bin" | grep 'not found' || fail "libraries not found"
    unexpected=$(readelf --dynamic "$bin" \
      | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p' \
      | grep -Ev '^(libc|libm|libgcc_s|libdl|libpthread|librt|libresolv|ld-linux[^.]*)\.so(\.[0-9]+)*$' \
      || true)
    [ -z "$unexpected" ] || fail "needs non-glibc libraries: $(tr '\n' ' ' <<< "$unexpected")"
    ;;
  *-apple-darwin)
    otool -L "$bin"
    unexpected=$(otool -L "$bin" | tail -n +2 | awk '{print $1}' \
      | grep -Ev '^(/usr/lib/|/System/Library/)' || true)
    [ -z "$unexpected" ] || fail "needs non-system libraries: $(tr '\n' ' ' <<< "$unexpected")"
    ;;
  *-windows-msvc)
    vswhere="/c/Program Files (x86)/Microsoft Visual Studio/Installer/vswhere.exe"
    dumpbin=$("$vswhere" -latest -products '*' \
      -find 'VC/Tools/MSVC/**/bin/Hostx64/x64/dumpbin.exe' | tr -d '\r' | head -1)
    [ -n "$dumpbin" ] || fail "dumpbin not found"
    dlls=$("$dumpbin" -nologo -dependents "$bin" | tr -d '\r' \
      | sed -n 's/^ \{4\}\([^ ]*\.[dD][lL][lL]\)$/\1/p')
    echo "$dlls"
    [ -n "$dlls" ] || fail "no DLL found by dumpbin"
    unexpected=
    while read -r dll; do
      lower=$(tr '[:upper:]' '[:lower:]' <<< "$dll")
      case "$lower" in
        # the debug C runtime (/MDd, LNK4098)
        vcruntime*d.dll | ucrtbased.dll | msvcp*d.dll) unexpected+=" $dll" ;;
        api-ms-win-*) ;;
        *) [ -f "/c/Windows/System32/$dll" ] || unexpected+=" $dll" ;;
      esac
    done <<< "$dlls"
    [ -z "$unexpected" ] || fail "needs non-system or debug DLLs:$unexpected"
    ;;
  *) fail "unknown target $target" ;;
esac
echo "$bin: linkage ok for $target"
