#!/usr/bin/env bash
# Usage: companion_summary.sh <owner/repo> <check-listing-output-file>
#
# For each "companion: sha256:<64 hex> <url>" line in the captured
# `cartouche check-listing` output, append to $GITHUB_STEP_SUMMARY the
# VirusTotal link and whether the file has a build attestation. Output with
# no companion line adds nothing. No secrets: gh uses GH_TOKEN only.
#
# Exit status: 1 if a downloaded file's SHA-256 differs from the line's
# (the CLI already checked it, so a change means the file moved underneath
# us); 0 otherwise. A missing attestation or a failed download is reported
# but does not fail the job.
set -u
repo="$1"
captured="$2"
summary="${GITHUB_STEP_SUMMARY:-/dev/null}"
status=0

while read -r tag hash url _; do
  [ "$tag" = "companion:" ] || continue
  hex="${hash#sha256:}"
  [[ "$hex" =~ ^[0-9a-f]{64}$ ]] || continue
  [[ "$url" =~ ^https:// ]] || continue

  work="$(mktemp -d)"
  {
    echo "### Companion program for \`$repo\`"
    echo ""
    echo "- File: $url"
    echo "- VirusTotal: https://www.virustotal.com/gui/file/$hex"
  } >> "$summary"

  if ! curl -fsSL -o "$work/companion" "$url"; then
    echo "- could not download the file to check it" >> "$summary"
  else
    actual="$(sha256sum "$work/companion" | cut -d' ' -f1)"
    if [ "$actual" != "$hex" ]; then
      echo "- **HASH MISMATCH**: listed $hex, downloaded $actual" >> "$summary"
      echo "::error::companion hash mismatch for $repo: listed $hex, downloaded $actual"
      status=1
    elif gh attestation verify "$work/companion" --repo "$repo" > "$work/gh.out" 2>&1; then
      echo "- build attestation: found" >> "$summary"
    else
      echo "- build attestation: none" >> "$summary"
    fi
  fi
  echo "" >> "$summary"
  rm -rf "$work"
done < "$captured"

exit "$status"
