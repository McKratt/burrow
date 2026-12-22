#!/usr/bin/env bash
# Checks that the documentation diagrams are sound and up to date:
#   1. scripts/docs-links.sh (links and the .puml/.svg pairing, no PlantUML needed);
#   2. `plantuml -checkonly` on every docs/diagrams/*.puml (syntax);
#   3. re-renders every diagram (scripts/docs-render.sh) into a temporary directory and compares each SVG
#      byte for byte with the committed docs/img/*.svg.
# PlantUML 1.2026.10 renders deterministically (two renders of every diagram were identical,
# the file holds no timestamp or random id), so no normalization is applied. If a future
# version stops being deterministic, compare after stripping only what differs, and say so here.
# plantroute 0.1.0 gave identical bytes over two runs too; its search is time-bounded (--effort),
# so a much slower machine could differ.
# Needs `plantuml` and `plantroute` on PATH: run it through `mise run docs:check`.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

command -v plantuml >/dev/null || {
  echo "docs-check: plantuml is not on PATH (run it as: mise run docs:check)" >&2
  exit 1
}

"$ROOT/scripts/docs-links.sh"

sources=(docs/diagrams/*.puml)
[ -e "${sources[0]}" ] || { echo "docs-check: no diagram source in docs/diagrams" >&2; exit 1; }

echo "docs-check: checking PlantUML syntax"
plantuml -checkonly "${sources[@]}" || { echo "docs-check: PlantUML found errors in a diagram" >&2; exit 1; }

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
echo "docs-check: re-rendering into a temporary directory"
"$ROOT/scripts/docs-render.sh" "$tmp" || { echo "docs-check: rendering failed" >&2; exit 1; }

stale=()
for src in "${sources[@]}"; do
  name="$(basename "$src" .puml)"
  if [ ! -f "$tmp/$name.svg" ]; then
    stale+=("$name (not rendered; check the @startuml name in $src)")
  elif ! cmp -s "$tmp/$name.svg" "docs/img/$name.svg"; then
    stale+=("$name")
  fi
done

if [ "${#stale[@]}" -ne 0 ]; then
  echo "docs-check: these diagrams are stale (docs/img differs from a fresh render of docs/diagrams):" >&2
  printf '  - %s\n' "${stale[@]}" >&2
  echo "docs-check: run 'mise run docs:diagrams' and commit docs/img" >&2
  exit 1
fi
echo "docs-check: OK (${#sources[@]} diagrams up to date)"
