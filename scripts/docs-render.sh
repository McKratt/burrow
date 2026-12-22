#!/usr/bin/env bash
# Renders every docs/diagrams/*.puml into the directory given as $1. plantroute then redraws the
# arrows of the diagrams it handles (it does not do sequence or activity diagrams).
# Needs `plantuml` and `plantroute` on PATH.
# Usage: scripts/docs-render.sh <out-dir>
set -euo pipefail

mkdir -p "$1"
out="$(cd "$1" && pwd)" # plantuml reads a relative -o from the source's folder
cd "$(dirname "${BASH_SOURCE[0]}")/.."

routed=(overview deployment storage-model)

plantuml -tsvg -o "$out" docs/diagrams/*.puml
sources=()
for name in "${routed[@]}"; do sources+=("docs/diagrams/$name.puml"); done
plantroute -p "$(command -v plantuml)" -o "$out" "${sources[@]}"
for name in "${routed[@]}"; do mv "$out/$name.routed.svg" "$out/$name.svg"; done
