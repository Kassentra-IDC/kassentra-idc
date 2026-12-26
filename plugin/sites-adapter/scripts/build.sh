#!/usr/bin/env bash
set -euo pipefail

project_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
dist_root="$project_root/dist"

rm -rf "$dist_root"
mkdir -p "$dist_root/server" "$dist_root/.openai"
# Keep the existing uploads compatible with the single-module artifact.
{
  sed -E 's/^export (const|class) /\1 /' "$project_root/worker/queue.js"
  sed '1{/^import { Queue } from /d;}' "$project_root/worker/index.js"
} > "$dist_root/server/index.js"
cp "$project_root/.openai/hosting.json" "$dist_root/.openai/hosting.json"

cp -r "$project_root/drizzle" "$dist_root/drizzle"
echo "Built $dist_root"
