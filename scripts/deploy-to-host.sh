#!/usr/bin/env bash
# Deploy this repo to the live VPS (ps5-dns:/opt/ps5-host) — local-first workflow:
# edit here, validate by hitting local host.py through the User's Guide, then deploy.
#
# Pushes CODE only. Operational state (.known17-ips, .ab-*-pct, .dualdonor-pct),
# certs, logs, dns.conf and backups are excluded (host-sync-excludes.txt), so the
# live fleet A/B + allowlist survive a deploy untouched.
#
# host.py open()s index.html / probes / JS per request, so served-file edits go
# LIVE immediately. Only a changed *.py needs a service restart; this script does
# it automatically (passwordless `sudo systemctl restart ps5-host`) when a .py moved.
#
#   scripts/deploy-to-host.sh --check    # dry-run: show what would change, do nothing
#   scripts/deploy-to-host.sh            # deploy; auto-restart only if a .py changed
#   scripts/deploy-to-host.sh --mirror   # also delete VPS files absent locally (true mirror)
#   scripts/deploy-to-host.sh --restart  # force a restart even if only JS/HTML changed
#   scripts/deploy-to-host.sh --no-restart
set -euo pipefail

HOST="${PS5_HOST_SSH:-ps5-dns}"
DST="${PS5_HOST_DIR:-/opt/ps5-host}"
SERVICE="${PS5_HOST_SERVICE:-ps5-host}"
DIR="$(cd "$(dirname "$0")/.." && pwd)"
EXCL="$DIR/scripts/host-sync-excludes.txt"
SSH='ssh -o ConnectTimeout=10 -o BatchMode=yes'

MIRROR=""; CHECK=""; RESTART="auto"
for a in "$@"; do case "$a" in
  --check)      CHECK=1 ;;
  --mirror)     MIRROR="--delete" ;;
  --restart)    RESTART="yes" ;;
  --no-restart) RESTART="no" ;;
  *) echo "unknown arg: $a" >&2; exit 2 ;;
esac; done

RS=(rsync -az --no-perms --no-owner --no-group --exclude-from="$EXCL" ${MIRROR:+$MIRROR} -e "$SSH")

if [ -n "$CHECK" ]; then
  echo "== dry-run DEPLOY: $DIR/ -> $HOST:$DST/ ${MIRROR:+(mirror)} =="
  "${RS[@]}" --dry-run -i "$DIR/" "$HOST:$DST/" | grep -vE '/$' || echo "(no changes)"
  exit 0
fi

echo "deploy  $DIR/  ->  $HOST:$DST/ ${MIRROR:+(mirror)}"
CHANGES="$("${RS[@]}" -i "$DIR/" "$HOST:$DST/")"
printf '%s\n' "$CHANGES" | grep -vE '/$' || echo "(no file changes)"

restart=0
case "$RESTART" in
  yes) restart=1 ;;
  no)  restart=0 ;;
  auto) printf '%s\n' "$CHANGES" | grep -qE '\.py$' && restart=1 ;;
esac

if [ "$restart" = 1 ]; then
  echo "restarting $SERVICE (a .py changed or forced)…"
  $SSH "$HOST" "sudo -n systemctl restart $SERVICE && sleep 1 && systemctl is-active $SERVICE"
else
  echo "no restart needed — served JS/HTML/probes are live per-request."
fi
echo "deployed."
