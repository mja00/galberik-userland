#!/usr/bin/env bash
# Reconcile this repo with the live VPS (ps5-dns:/opt/ps5-host) — one-way PULL.
# Use only while the host is still being edited live; once you edit local-first and
# deploy, drift stops and you won't need this. Brings live code changes back into
# the repo WITHOUT touching excluded operational state (see host-sync-excludes.txt).
# After it runs, review `git status` and commit.
#
#   scripts/pull-from-host.sh            # pull, then review git status
#   scripts/pull-from-host.sh --check    # dry-run: show what would change
set -euo pipefail

HOST="${PS5_HOST_SSH:-ps5-dns}"
SRC="${PS5_HOST_DIR:-/opt/ps5-host}"
DIR="$(cd "$(dirname "$0")/.." && pwd)"
EXCL="$DIR/scripts/host-sync-excludes.txt"
SSH='ssh -o ConnectTimeout=10 -o BatchMode=yes'
RS=(rsync -az --no-perms --no-owner --no-group --exclude-from="$EXCL" -e "$SSH")

if [ "${1:-}" = "--check" ]; then
  echo "== dry-run PULL: $HOST:$SRC/ -> $DIR/ =="
  "${RS[@]}" --dry-run -i "$HOST:$SRC/" "$DIR/" | grep -vE '/$' || echo "(no changes)"
  exit 0
fi

echo "pull  $HOST:$SRC/  ->  $DIR/"
"${RS[@]}" "$HOST:$SRC/" "$DIR/"
echo "done. review with:  git -C '$DIR' status   (then commit)"
