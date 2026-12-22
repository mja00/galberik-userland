#!/usr/bin/env bash
# Uploads the served ELFs to the CDN as <stem>-<sha1[:8]>.elf, the names host.py redirects to.
# Run after every ELF sync; already-published builds are skipped.
set -euo pipefail

DEST="${CDN_DEST:-cdn:}"
POC=/opt/ps5-host/document/en/ps5/src/poc

existing=$(rclone lsf "$DEST")
for f in bootstrapper.elf ftpsrv-ps5.elf shsrv-ps5.elf klogsrv-ps5.elf; do
  name="${f%.elf}-$(sha1sum "$POC/$f" | cut -c1-8).elf"
  if grep -qxF "$name" <<<"$existing"; then
    echo "have     $name"
    continue
  fi
  # Bucket-scoped Spaces keys can't create/check buckets, which rclone tries by default.
  rclone copyto "$POC/$f" "$DEST$name" \
    --s3-no-check-bucket \
    --s3-acl public-read \
    --header-upload "Cache-Control: public, max-age=31536000, immutable" \
    --header-upload "Content-Type: application/octet-stream"
  echo "uploaded $name"
done
