#!/usr/bin/env bash
# 一鍵：重建全部 lab 容器 → 檢查網路隔離 → 跑整套測試 → 收掉容器。
# 一定要用「剛啟動的容器」跑：部分官方 secure 版的安全狀態是 process 全域，殘留狀態會影響結果。
# 不管是啟動失敗、測試失敗還是 Ctrl-C，都會收掉容器；只有測試跑完且設了 KEEP_UP=1 才會留著。
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
keep=0
cleanup() { [ "$keep" = 1 ] || "$HERE/labctl.sh" down; }
trap cleanup EXIT
trap 'exit 130' INT TERM

"$HERE/labctl.sh" up all || { echo "labctl up failed; not running tests" >&2; exit 1; }
"$HERE/labctl.sh" isolation || { echo "lab containers are not isolated; not running tests" >&2; exit 1; }
LAB_STRICT=1 "$HERE/runtests.sh" "$@"
status=$?
[ "${KEEP_UP:-0}" = 1 ] && keep=1
exit $status
