#!/usr/bin/env bash
# Tests scripts/dependabot-check.sh against a throwaway repository.
set -euo pipefail

check="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/dependabot-check.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
git init -q .
mkdir -p .github/workflows server/crates/a web ios/App.xcodeproj/x

entry() { printf '  - package-ecosystem: %s\n    directory: "%s"\n' "$1" "$2" >>.github/dependabot.yml; }
passes() { "$check" . >/dev/null || { echo "test: expected a pass: $1" >&2; exit 1; }; }
fails() { ! "$check" . >/dev/null 2>&1 || { echo "test: expected a failure: $1" >&2; exit 1; }; }

echo 'updates:' >.github/dependabot.yml
touch .github/workflows/ci.yml server/Cargo.toml server/crates/a/Cargo.toml
fails "nothing is watched"
entry github-actions /
entry cargo /server
passes "a workspace member is covered by the workspace entry"

touch web/package.json
fails "unwatched npm project"
entry npm /
fails "npm does not inherit a parent entry"
entry npm /web
passes "npm watched"

touch ios/App.xcodeproj/x/Package.resolved
fails "unwatched Xcode packages"
entry swift /ios
passes "the Xcode project's folder is watched"

echo "dependabot-check.test: OK"
