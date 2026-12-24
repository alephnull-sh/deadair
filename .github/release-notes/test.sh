#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
workflow="$repo_root/.github/workflows/release.yml"
notes_dir="$repo_root/.github/release-notes"

grep -Fq 'notes_path=".github/release-notes/${VERSION}.md"' "$workflow"
grep -Fq 'if [ ! -s "$notes_path" ]; then' "$workflow"
grep -Fq 'cp -- "$notes_path" release-notes.md' "$workflow"

if grep -Eq 'git log|--generate-notes' "$workflow"; then
	printf 'release workflow must use curated tag-specific notes\n' >&2
	exit 1
fi

test -s "$notes_dir/v0.10.0.md"
test -s "$notes_dir/v1.0.0.md"
test -s "$notes_dir/v1.1.0.md"
for notes in "$notes_dir"/v*.md; do
	release_version=$(basename "$notes" .md)
	grep -Fxq "# ${release_version}" "$notes"
done
