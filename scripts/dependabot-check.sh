#!/usr/bin/env bash
# Fails when the repository holds a technology that .github/dependabot.yml does not watch.
# A technology that is not detected yet gets a new line in the `case` below.
# mise.toml is absent on purpose: Dependabot has no mise ecosystem.
# Usage: scripts/dependabot-check.sh [repo-root]
set -euo pipefail

cd "${1:-$(dirname "${BASH_SOURCE[0]}")/..}"

# One "<ecosystem> <directory>" line per entry.
entries="$(awk '
  /^[[:space:]]*- package-ecosystem:/ { eco = $3 }
  /^[[:space:]]*directory:/ { print eco, $2 }
' .github/dependabot.yml | tr -d "\"'")"

missing=0
while IFS= read -r -d '' file; do
  dir="$(dirname "/$file")"
  nested=false # true: an entry on a parent folder covers it (workspaces, multi-module builds)
  case "/$file" in
    /.github/workflows/*.yml | /.github/workflows/*.yaml) eco=github-actions dir=/ ;;
    */Cargo.toml) eco=cargo nested=true ;;
    */package.json) eco=npm ;;
    */Package.swift) eco=swift ;;
    */*.xcodeproj/*/Package.resolved) eco=swift dir="${dir%/*.xcodeproj*}" dir="${dir:-/}" ;;
    */build.gradle | */build.gradle.kts | */settings.gradle | */settings.gradle.kts) eco=gradle nested=true ;;
    */Dockerfile | */Dockerfile.* | *.Dockerfile) eco=docker ;;
    */compose.y*ml | */docker-compose*.y*ml) eco=docker-compose ;;
    */pyproject.toml | */requirements*.txt) eco='pip|uv' ;;
    */go.mod) eco=gomod ;;
    */Gemfile) eco=bundler ;;
    /.gitmodules) eco=gitsubmodule ;;
    */rust-toolchain | */rust-toolchain.toml) eco=rust-toolchain ;;
    */devcontainer.json) eco=devcontainers dir=/ ;;
    *) continue ;;
  esac
  parent="$dir"
  while :; do
    grep -qxE "($eco) $parent" <<<"$entries" && continue 2
    { $nested && [ "$parent" != / ]; } || break
    parent="$(dirname "$parent")"
  done
  echo "dependabot-check: /$file needs a '${eco%%|*}' entry for directory '$dir' in .github/dependabot.yml" >&2
  missing=1
done < <(git ls-files -z --cached --others --exclude-standard)

[ "$missing" -eq 0 ] || exit 1
echo "dependabot-check: OK"
