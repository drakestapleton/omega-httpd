#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OMC="${OMC_BIN:-$HOME/canon/omega-mv/seed/out/omc}"
PIN_SHA="28fca13d44054e26f78c33d1753fd5c005d08e9144d95985c90bd75b60885072"

if [ ! -x "$OMC" ]; then
  echo "ERROR: omc not found at $OMC" >&2
  exit 2
fi
GOT_SHA="$(sha256sum "$OMC" | awk '{print $1}')"
if [ "${ALLOW_UNPINNED_OMC:-0}" != "1" ] && [ "$GOT_SHA" != "$PIN_SHA" ]; then
  echo "ERROR: omc sha256 mismatch: got $GOT_SHA expected $PIN_SHA" >&2
  exit 2
fi

mkdir -p "$ROOT/bin"
{ printf 'om2\n'; cat "$ROOT/om/sha256.om" "$ROOT/om/omega_httpd.om"; } | "$OMC" > "$ROOT/bin/omega-httpd.tmp"
chmod +x "$ROOT/bin/omega-httpd.tmp"
mv -f "$ROOT/bin/omega-httpd.tmp" "$ROOT/bin/omega-httpd"

{ printf 'om2\n'; cat "$ROOT/om/sha256.om" "$ROOT/om/httpd_gate.om"; } | "$OMC" > "$ROOT/bin/httpd-gate.tmp"
chmod +x "$ROOT/bin/httpd-gate.tmp"
mv -f "$ROOT/bin/httpd-gate.tmp" "$ROOT/bin/httpd-gate"

if command -v gcc >/dev/null 2>&1; then
  gcc -O3 -pthread -Wall -Wextra -o "$ROOT/bin/wrk_lite.tmp" "$ROOT/bench/wrk_lite.c"
  mv -f "$ROOT/bin/wrk_lite.tmp" "$ROOT/bin/wrk_lite"
  if gcc -O3 -pthread -static -o "$ROOT/bin/wrk_lite_static.tmp" "$ROOT/bench/wrk_lite.c" 2>/dev/null; then
    mv -f "$ROOT/bin/wrk_lite_static.tmp" "$ROOT/bin/wrk_lite_static"
  fi
fi

sha256sum "$ROOT/bin/omega-httpd" "$ROOT/bin/httpd-gate"
stat -c '%s %n' "$ROOT/bin/omega-httpd" "$ROOT/bin/httpd-gate"
