#!/usr/bin/env bash
# Regenerates the gRPC code from a ZITADEL release and records it in ZITADEL_VERSION.
#
# Usage: scripts/update-zitadel.sh v4.23.2 [breaking-changes-file]
#
# Leaves the repository untouched when the release does not change the API.
set -euo pipefail
cd "$(dirname "$0")/.."

new_version="${1:?Usage: scripts/update-zitadel.sh <version> [breaking-changes-file]}"
breaking_file="${2:-}"
old_version="$(tr -d '[:space:]' < ZITADEL_VERSION)"

if [[ ! "$new_version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "Invalid ZITADEL version: $new_version" >&2
  exit 1
fi

work_dir="$(mktemp -d)"
trap 'rm -rf "$work_dir"' EXIT

buf() { npx --yes @bufbuild/buf@1.76.0 "$@"; }

for version in "$old_version" "$new_version"; do
  if [[ ! -d "$work_dir/$version" ]]; then
    git -c advice.detachedHead=false clone --quiet --depth 1 --filter=blob:none --sparse \
      --branch "$version" https://github.com/zitadel/zitadel.git "$work_dir/$version"
    git -C "$work_dir/$version" sparse-checkout set proto
  fi
done

if [[ "$old_version" != "$new_version" ]] && diff -r "$work_dir/$old_version/proto" "$work_dir/$new_version/proto" > /dev/null; then
  echo "No API changes between $old_version and $new_version."
  exit 0
fi

# Compare with buf's strictest rules: ZITADEL's own configuration ignores beta packages, which the SDK also exposes
buf build "$work_dir/$old_version" -o "$work_dir/old.binpb"
buf build "$work_dir/$new_version" -o "$work_dir/new.binpb"
status=0
buf breaking "$work_dir/new.binpb" --against "$work_dir/old.binpb" --exclude-imports \
  --config '{"version":"v2","breaking":{"use":["FILE"]}}' > "$work_dir/breaking.txt" || status=$?

# buf exits with 100 when it finds breaking changes; anything else is a real error
if (( status != 0 && status != 100 )); then
  cat "$work_dir/breaking.txt" >&2
  exit "$status"
fi

if [[ -n "$breaking_file" ]]; then
  cp "$work_dir/breaking.txt" "$breaking_file"
fi

if [[ -s "$work_dir/breaking.txt" ]]; then
  echo "Breaking API changes:"
  cat "$work_dir/breaking.txt"
else
  echo "No breaking API changes."
fi

# Generate next to the repository first, so a failure never leaves it without code
buf generate "$work_dir/$new_version" --template ZitadelSDK/buf.gen.yaml \
  --include-imports --path "$work_dir/$new_version/proto/zitadel" -o "$work_dir/generated"

for directory in "$work_dir"/generated/*/; do
  name="$(basename "$directory")"
  rm -rf "ZitadelSDK/$name"
  cp -r "$directory" "ZitadelSDK/$name"
done

echo "$new_version" > ZITADEL_VERSION
echo "Updated from $old_version to $new_version."
