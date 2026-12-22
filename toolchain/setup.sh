#!/usr/bin/env bash
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
commit="$(cat "$here/RATTLE_COMMIT")"
dir="${RATTLE_DIR:?set RATTLE_DIR to the directory that holds, or will hold, the Rattle checkout}"
if ! git -C "$dir" rev-parse --git-dir >/dev/null 2>&1; then
  git clone https://github.com/anthropics/rattle.git "$dir"
fi
have="$(git -C "$dir" rev-parse HEAD)"
if [ "$have" != "$commit" ]; then
  git -C "$dir" fetch origin "$commit"
  git -C "$dir" checkout --detach "$commit"
fi
patch_sum="$(sha256sum "$here/rattle-isa.patch" | cut -d' ' -f1)"
stamp="$dir/.sidewinder-isa"
rebuild=0
if [ "$(cat "$stamp" 2>/dev/null)" != "$patch_sum" ]; then
  if [ ! -e "$stamp" ] && [ -n "$(git -C "$dir" status --porcelain --untracked-files=no)" ]; then
    echo "setup: $dir has changes that are not ours; give RATTLE_DIR a clean checkout" >&2
    exit 1
  fi
  git -C "$dir" checkout -- .
  git -C "$dir" apply "$here/rattle-isa.patch"
  echo "$patch_sum" > "$stamp"
  rebuild=1
fi
ln -sfn "$dir" "$here/rattle"
if [ "$rebuild" = 1 ] || [ ! -x "$dir/rattle/build/rattle" ]; then
  echo "rattle compiler missing; bootstrapping (hours)" >&2
  (cd "$dir/antt" && rustup target add x86_64-unknown-linux-musl)
  (cd "$dir/rattle" && ./bootstrap.sh)
fi
"$dir/rattle/build/rattle" --version 2>/dev/null || true
mkdir -p "$here/../.claude/skills"
cp -r "$dir/skills/rattle" "$dir/skills/antt" "$here/../.claude/skills/"
