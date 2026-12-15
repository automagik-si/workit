#!/usr/bin/env bash
# Stamp the release version into the staged plugin manifests atomically.
# Usage: .github/scripts/stamp-plugin-version.sh <version> <plugin_dir>
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "usage: $0 <version> <plugin_dir>" >&2
  exit 1
fi

raw_version="$1"
plugin_dir="$2"
version="${raw_version#v}"

semver_re='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-((0|[1-9][0-9]*)|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(\.((0|[1-9][0-9]*)|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$'
if ! [[ "$version" =~ $semver_re ]]; then
  echo "invalid release version: ${raw_version}" >&2
  exit 1
fi

if ! command -v jq >/dev/null 2>&1; then
  echo "jq is required to stamp plugin manifests" >&2
  exit 1
fi

if [ ! -d "$plugin_dir" ]; then
  echo "plugin directory does not exist: ${plugin_dir}" >&2
  exit 1
fi

manifests=(
  "plugin.json"
  "package.json"
  "openclaw.plugin.json"
)

for name in "${manifests[@]}"; do
  target="${plugin_dir}/${name}"
  if [ ! -f "$target" ]; then
    echo "missing required plugin manifest: ${target}" >&2
    exit 1
  fi
done

tmp_file=""
cleanup() {
  if [ -n "$tmp_file" ] && [ -e "$tmp_file" ]; then
    rm -f "$tmp_file"
  fi
}
trap cleanup EXIT

for name in "${manifests[@]}"; do
  target="${plugin_dir}/${name}"
  tmp_file="$(mktemp "${plugin_dir}/.${name}.XXXXXX")"
  jq --arg v "$version" '.version = $v' "$target" > "$tmp_file"
  chmod 0644 "$tmp_file"
  mv -f "$tmp_file" "$target"
  tmp_file=""
done
