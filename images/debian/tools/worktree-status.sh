#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# The work tree of a repository as git sees it, without some paths: worktree-status.sh TOP [EXCLUDE...]
#   prints `git status --porcelain --untracked-files=all` of TOP (untracked included, ignored not) for the whole tree
#   except each EXCLUDE (a path relative to TOP, taken literally, with everything below it). git leaves the excluded
#   paths out itself (pathspec), they are not filtered from its output, so the quoting git applies to unusual names
#   (non-ASCII, `"`, control characters) does not matter. Read only: git writes no index refresh (--no-optional-locks).
# images/debian/systemd-stub/build.sh compares the output before and after its build; tests/ci/worktree-status-selftest.sh
set -euo pipefail
top=${1:?usage: worktree-status.sh TOP [EXCLUDE...]}
shift
spec=(.)
for x in "$@"; do
  case $x in
    '' | /* | ../* | */../* | .. | */..) echo "worktree-status.sh: exclude '$x' is not a path inside TOP" >&2; exit 2 ;;
  esac
  spec+=(":(exclude,literal)$x")
done
git -c safe.directory="$top" -C "$top" --no-optional-locks status --porcelain --untracked-files=all -- "${spec[@]}"
