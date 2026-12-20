#!/bin/sh
# Poll the rolling GitHub release and deploy a newer build.
# Config: /etc/pve-agent/update.env with REPO=owner/name (public repo).
set -eu
REPO=""
[ -f /etc/pve-agent/update.env ] && . /etc/pve-agent/update.env
[ -n "$REPO" ] || { echo "REPO is not set in /etc/pve-agent/update.env" >&2; exit 1; }
base="/opt/pve-agent"
state="$base/.deployed-release"
api="https://api.github.com/repos/$REPO/releases/tags/latest"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
curl -fsSL -H "Accept: application/vnd.github+json" "$api" -o "$tmp/release.json"
# Extract asset URLs and the release name without jq.
asset_url() {
  grep -o '"browser_download_url": *"[^"]*'"$1"'"' "$tmp/release.json" | head -1 | sed 's/.*: *"//; s/"$//'
}
bin_url="$(asset_url 'pve-agent-linux-amd64')"
sum_url="$(asset_url 'pve-agent-linux-amd64.sha256')"
title="$(grep -o '"name": *"[^"]*"' "$tmp/release.json" | head -1 | sed 's/.*: *"//; s/"$//')"
version="$(printf '%s' "$title" | sed -n 's/.*(\([0-9a-f]*\)).*/\1/p')"
[ -n "$bin_url" ] && [ -n "$sum_url" ] && [ -n "$version" ] || { echo "release metadata incomplete" >&2; exit 1; }
if [ -f "$state" ] && [ "$(cat "$state")" = "$version" ]; then
  exit 0
fi
curl -fsSL "$bin_url" -o "$tmp/pve-agent-linux-amd64"
curl -fsSL "$sum_url" -o "$tmp/pve-agent-linux-amd64.sha256"
(cd "$tmp" && sha256sum -c pve-agent-linux-amd64.sha256 >/dev/null)
dest="$base/releases/$version"
mkdir -p "$dest"
install -m 755 "$tmp/pve-agent-linux-amd64" "$dest/pve-agent"
prev="$(readlink "$base/current" || true)"
ln -sfn "$dest" "$base/current"
if systemctl restart svc-pve-agent && sleep 2 && systemctl is-active --quiet svc-pve-agent; then
  printf '%s\n' "$version" > "$state"
  echo "deployed $version"
else
  echo "new build failed health check; rolling back" >&2
  [ -n "$prev" ] && ln -sfn "$prev" "$base/current"
  systemctl restart svc-pve-agent || true
  exit 1
fi
