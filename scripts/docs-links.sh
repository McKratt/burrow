#!/usr/bin/env bash
# Checks the documentation links without needing PlantUML:
#   1. every Markdown image link to an .svg in README.md and docs/*.md resolves to a file;
#   2. every docs/img/*.svg is referenced by at least one page;
#   3. every docs/diagrams/*.puml has a matching docs/img/*.svg;
#   4. every relative Markdown link (and image) in those pages resolves to a file.
# Only the file part of a link is checked: an #anchor is not verified.
# Usage: scripts/docs-links.sh   (run from anywhere; it works on the repository root)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

errors=0
fail() { echo "docs-links: $*" >&2; errors=$((errors + 1)); }

pages=(README.md)
for page in docs/*.md; do pages+=("$page"); done

referenced="$(mktemp)"
trap 'rm -f "$referenced"' EXIT

for page in "${pages[@]}"; do
  [ -f "$page" ] || { fail "missing page $page"; continue; }
  dir="$(dirname "$page")"
  # Drop fenced code blocks (their content is not links), then pull out every `](target)`.
  while IFS= read -r target; do
    # Remove the title part ("... \"title\"") and surrounding angle brackets.
    target="${target%% *}"
    target="${target#<}"; target="${target%>}"
    case "$target" in
      http://*|https://*|mailto:*|'#'*|'') continue ;;
    esac
    file="${target%%#*}"
    file="${file%%\?*}"
    [ -n "$file" ] || continue
    resolved="$dir/$file"
    if [ ! -e "$resolved" ]; then
      fail "$page: link target does not exist: $target"
      continue
    fi
    # Normalize the resolved path so docs/./img/x.svg and docs/../docs/img/x.svg compare equal.
    norm="$(cd "$(dirname "$resolved")" && pwd)/$(basename "$resolved")"
    echo "${norm#"$ROOT"/}" >> "$referenced"
  done < <(awk '/^```/ { fence = !fence; next } !fence' "$page" \
             | grep -o '\]([^)]*)' | sed -e 's/^](//' -e 's/)$//' || true)
done

# 2. Every rendered diagram is used by some page.
for svg in docs/img/*.svg; do
  [ -e "$svg" ] || { fail "docs/img holds no SVG"; break; }
  grep -qxF "$svg" "$referenced" || fail "$svg is not referenced by any page"
done

# 3. Every diagram source has its rendered picture.
for src in docs/diagrams/*.puml; do
  [ -e "$src" ] || { fail "docs/diagrams holds no .puml"; break; }
  name="$(basename "$src" .puml)"
  [ -f "docs/img/$name.svg" ] || fail "$src has no docs/img/$name.svg (run: mise run docs:diagrams)"
done

if [ "$errors" -ne 0 ]; then
  echo "docs-links: $errors problem(s)" >&2
  exit 1
fi
echo "docs-links: OK (${#pages[@]} pages checked)"
