#!/usr/bin/env bash
# Pre-console lint for a poc payload. Catches the two failure classes that only surface
# on-console (wasting a full chain run + User's Guide reopen):
#   1. syntax errors            -> node --check
#   2. redeclaring a chain global (const/let/function) that the classic-global src files
#      already define in shared scope -> "Can't create duplicate variable" at load.
# Usage: ./lint.sh dce_foo.js   (defaults to payload.js)
set -euo pipefail
cd "$(dirname "$0")"
PROBE="${1:-payload.js}"
SRC=".."   # ps5/src

fail=0

# 1. syntax
if ! node --check "$PROBE" 2>/tmp/lint.$$; then
  echo "SYNTAX ERROR in $PROBE:"; cat /tmp/lint.$$; fail=1
fi
rm -f /tmp/lint.$$

# 2. redeclaration scan: collect top-level const/let/function names from every non-poc
# src .js (the classic globals), then flag any the probe also declares at top level.
globals=$(rg --no-filename -o '^(?:const|let|function)\s+([A-Za-z_$][\w$]*)' -r '$1' \
  "$SRC"/*.js "$SRC"/webkit/*.js "$SRC"/native/*.js "$SRC"/firmware/*.js "$SRC"/firmware/*/*.js 2>/dev/null | sort -u)

probe_decls=$(rg --no-filename -o '^(?:const|let|function)\s+([A-Za-z_$][\w$]*)' -r '$1' "$PROBE" | sort -u)

dupes=$(comm -12 <(echo "$globals") <(echo "$probe_decls") || true)
if [ -n "$dupes" ]; then
  echo "REDECLARES chain global(s) in $PROBE (will throw 'duplicate variable' at load):"
  echo "$dupes" | sed 's/^/  - /'
  fail=1
fi

if [ "$fail" -eq 0 ]; then echo "OK: $PROBE clean (syntax + no global collisions)"; fi
exit $fail
