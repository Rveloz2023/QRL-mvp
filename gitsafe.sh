#!/bin/bash
# Wrapper to work around this sandbox's FUSE mount not supporting unlink,
# which leaves stale git lock files after every operation.
cd /sessions/sweet-relaxed-pascal/mnt/outputs/qrl_mvp
for f in .git/index.lock .git/HEAD.lock .git/MERGE_HEAD.lock .git/ORIG_HEAD.lock .git/refs/heads/master.lock .git/MERGE_HEAD .git/MERGE_MSG; do
  if [ -e "$f" ]; then
    mv "$f" "$f.stale.$RANDOM" 2>/dev/null
  fi
done
git "$@"
EXIT=$?
# clear any lock the command we just ran left behind, so the NEXT call starts clean
for f in .git/index.lock .git/HEAD.lock .git/MERGE_HEAD.lock .git/ORIG_HEAD.lock .git/refs/heads/master.lock; do
  if [ -e "$f" ]; then
    mv "$f" "$f.stale.$RANDOM" 2>/dev/null
  fi
done
exit $EXIT
