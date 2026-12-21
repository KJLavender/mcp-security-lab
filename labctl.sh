#!/usr/bin/env bash
# 在 WSL 裡啟停 lab 容器（取代 docker compose，因為本機沒裝 compose plugin）。
# 用法：./labctl.sh up 01 02 ... | up all | down | ps | isolation
#
# 每題起三個容器：vulnerable / secure（官方）/ mine（自己的修補）。
# mine 沿用 secure 的 image，把 mine/labNN/server.py 掛成 /app/mine_server.py 來跑；
# 官方的 /app/server.py 留在原處，mine 需要時可以 `import server as upstream` 重用種子資料，
# 這樣自己的 repo 不必複製 lab 原始碼。
#
# 隔離：每題一個 --internal 網路，連不到外網，也連不到別題的容器。
# port 由 mcplab-gateway（gateway.py）轉發，一律只綁 127.0.0.1。
set -euo pipefail

LAB_ROOT="${LAB_ROOT:-$HOME/mcp-labs/mcp-breach-to-fix-labs}"
UPSTREAM_COMMIT=cc545b9  # 測試結果是對這個版本跑出來的
HERE="$(cd "$(dirname "$0")" && pwd)"
PREFIX="mcplab"
OUTBOX="$PREFIX-outbox"
GATEWAY="$PREFIX-gateway"
GATEWAY_IMAGE="python:3.10-slim"  # 跟 lab 同一個 base image
JOBS="${JOBS:-4}"                 # 同時處理幾題
HARDEN=(--security-opt no-new-privileges --memory 512m --pids-limit 256)
ALL_LABS=(01 02 03 04 05 06 07 08 09)

# up 分兩階段：全部 build 完（PHASE=build）才開始啟動（PHASE=run），階段內各題平行。
# build 失敗時就不會有任何漏洞容器跑起來。
# 兩階段走同一份 lab 定義，build() 和 run() 只在自己的階段做事。
PHASE=""

build() {  # build <tag> <context> <dockerfile>
  [ "$PHASE" = build ] || return 0
  # WSL 的 docker bridge 有時連不到外網（pip/apt 會 Network unreachable），build 階段走 host 網路。
  docker build --network host -q -t "$1" -f "$2/$3" "$2" >/dev/null
}

run() {  # run <lab> <name> <port> [docker run args...] <image> [cmd...]
  [ "$PHASE" = run ] || return 0
  local lab="$1" name="$2" port="$3"; shift 3
  docker rm -f "$name" >/dev/null 2>&1 || true
  docker run -d --name "$name" --network "$PREFIX-net-$lab" --label "$PREFIX.port=$port" \
    --cap-drop ALL "${HARDEN[@]}" "$@" >/dev/null
}

# trio <lab> <vuln ctx> <vuln dockerfile> <secure ctx> <secure dockerfile> <vp> <sp> <mp> [額外 docker run 參數...]
# 額外參數裡的 {v} 會換成 vulnerable / secure / mine。
trio() {
  local n="$1" vctx="$LAB_ROOT/$2" vdf="$3" sctx="$LAB_ROOT/$4" sdf="$5" vp="$6" sp="$7" mp="$8"
  shift 8
  build "$PREFIX-$n-vulnerable" "$vctx" "$vdf"
  build "$PREFIX-$n-secure" "$sctx" "$sdf"
  run "$n" "$PREFIX-$n-vulnerable" "$vp" "${@//\{v\}/vulnerable}" "$PREFIX-$n-vulnerable"
  run "$n" "$PREFIX-$n-secure" "$sp" "${@//\{v\}/secure}" "$PREFIX-$n-secure"
  run "$n" "$PREFIX-$n-mine" "$mp" "${@//\{v\}/mine}" -v "$HERE/mine/lab$n/server.py:/app/mine_server.py:ro" \
    "$PREFIX-$n-secure" uvicorn mine_server:mcp.app --host 0.0.0.0 --port 8000
  if [ "$PHASE" = run ]; then echo "lab $n: vulnerable=$vp secure=$sp mine=$mp"; fi
}

start_db() {  # Lab 04 的 Postgres
  local dir="$1"
  docker rm -f "$PREFIX-xata-db" >/dev/null 2>&1 || true
  # 主控制點在 DB：額外掛一支 init SQL 建立唯讀角色 mcp_ro（給 mine 用）
  docker run -d --name "$PREFIX-xata-db" --network "$PREFIX-net-04" --network-alias xata-db "${HARDEN[@]}" \
    -e POSTGRES_USER=mcp -e POSTGRES_PASSWORD=password -e POSTGRES_DB=xata \
    -v "$dir/db/seed.sql:/docker-entrypoint-initdb.d/01_seed.sql:ro" \
    -v "$HERE/mine/lab04/readonly_role.sql:/docker-entrypoint-initdb.d/02_mine_readonly_role.sql:ro" \
    postgres:15-alpine >/dev/null
  local i
  for i in $(seq 60); do
    docker exec "$PREFIX-xata-db" pg_isready -U mcp -d xata -h 127.0.0.1 >/dev/null 2>&1 && return 0
    sleep 1
  done
  echo "xata-db not ready after 60s" >&2; docker logs --tail 20 "$PREFIX-xata-db" >&2; return 1
}

lab() {
  local L
  if [ "$PHASE" = run ]; then
    docker network inspect "$PREFIX-net-$1" >/dev/null 2>&1 \
      || docker network create --internal "$PREFIX-net-$1" >/dev/null
  fi
  case "$1" in
    01) L=01-Asana-multi-tenant-authorization-bypass
        trio 01 $L vulnerable/Dockerfile $L secure/Dockerfile 8101 9001 7001 ;;  # 8001 被 jtb-ocr 佔用
    02) L=02-filesystem-prefix-bypass-cve-2025-53110
        trio 02 $L/vulnerable Dockerfile $L/secure Dockerfile 8002 9002 7002 \
          -v "$LAB_ROOT/$L/files:/app/files:ro" ;;
    03) L=03-hidden-instructions-in-tool-responses
        build "$PREFIX-03-helper" "$LAB_ROOT/$L" helper/Dockerfile
        run 03 "$PREFIX-03-helper" 8003 "$PREFIX-03-helper"
        # 寄件紀錄放到共用 volume，測試才看得到「實際寫出去的內容」
        trio 03 $L whatsapp/vulnerable/Dockerfile $L whatsapp/secure/Dockerfile 8004 9004 7004 \
          -v "$OUTBOX:/outbox" -e "WHATSAPP_OUTBOX=/outbox/{v}.log" ;;
    04) L=04-xata-readonly-bypass
        if [ "$PHASE" = run ]; then start_db "$LAB_ROOT/$L"; fi
        trio 04 $L vulnerable/Dockerfile $L secure/Dockerfile 8020 9020 7020 \
          -e PG_DSN=postgresql://mcp:password@xata-db:5432/xata ;;
    05) L=05-news-prompt-exfiltration
        trio 05 $L vulnerable/Dockerfile $L secure/Dockerfile 8005 9005 7005 ;;
    06) L=06-log-poisoning-incident-response
        trio 06 $L vulnerable/Dockerfile $L secure/Dockerfile 8006 9006 7006 ;;
    07) L=07-sql-injection-stored-prompt
        # 上游 Dockerfile 裝 "mcp[cli]" 沒鎖版本，mcp 2.x 把 FastMCP 改名後 server 起不來；
        # 跟其他題一樣鎖在 <2（冪等，只改本機 clone）。
        if [ "$PHASE" = build ]; then
          sed -i 's/"mcp\[cli\]" /"mcp[cli]>=1.21,<2" /' "$LAB_ROOT/$L"/{vulnerable,secure}/Dockerfile
        fi
        trio 07 $L/vulnerable Dockerfile $L/secure Dockerfile 9007 9907 7007 ;;
    08) L=08-command-injection-in-mcp-cli-wrappers
        trio 08 $L vulnerable/Dockerfile $L secure/Dockerfile 8008 9008 7008 \
          -v "$LAB_ROOT/$L/secrets:/app/secrets:ro" ;;
    09) L=09-github-public-issue-injection
        trio 09 $L vulnerable/Dockerfile $L secure/Dockerfile 8009 9009 7009 ;;
    *) echo "unknown lab: $1" >&2; exit 1 ;;
  esac
}

lab_ports() {  # 印出目前每個 lab 容器的 port=name
  docker ps -a --filter "label=$PREFIX.port" --format "{{.Label \"$PREFIX.port\"}}={{.Names}}"
}

check_upstream() {
  if [ ! -d "$LAB_ROOT" ]; then
    echo "找不到上游 lab：$LAB_ROOT（見 README 的 git clone 步驟）" >&2; exit 1
  fi
  local head; head="$(git -C "$LAB_ROOT" rev-parse HEAD 2>/dev/null || true)"
  case "$head" in
    "$UPSTREAM_COMMIT"*) ;;
    *) echo "warning: 上游 lab 是 ${head:-unknown}，不是測過的 $UPSTREAM_COMMIT，結果可能不同" >&2 ;;
  esac
}

each_lab() {  # each_lab <build|run> <lab...>：平行處理；任何一題失敗就印出 log 並結束
  local phase="$1" logs l failed=0; shift
  logs="$(mktemp -d)"
  for l in "$@"; do
    while [ "$(jobs -rp | wc -l)" -ge "$JOBS" ]; do wait -n || true; done
    # 獨立 process 才有自己的 set -e（放在 || 左邊的函式不會因錯誤中止）
    { bash "$HERE/labctl.sh" _phase "$phase" "$l" >"$logs/$l.log" 2>&1 || touch "$logs/$l.failed"; } &
  done
  wait
  for l in "$@"; do
    if [ -e "$logs/$l.failed" ]; then
      failed=1; echo "=== lab $l $phase failed ===" >&2; tail -20 "$logs/$l.log" >&2
    elif [ "$phase" = run ]; then cat "$logs/$l.log"
    fi
  done
  rm -rf "$logs"
  return $failed
}

start_gateway() {
  local routes=() publish=() r net
  mapfile -t routes < <(lab_ports)
  for r in "${routes[@]}"; do publish+=(-p "127.0.0.1:${r%%=*}:${r%%=*}"); done
  docker rm -f "$GATEWAY" >/dev/null 2>&1 || true
  docker create --name "$GATEWAY" --cap-drop ALL "${HARDEN[@]}" "${publish[@]}" \
    -v "$HERE/gateway.py:/gateway.py:ro" "$GATEWAY_IMAGE" python -u /gateway.py "${routes[@]}" >/dev/null
  for net in $(docker network ls --filter "name=^$PREFIX-net-" --format '{{.Name}}'); do
    docker network connect "$net" "$GATEWAY"
  done
  docker start "$GATEWAY" >/dev/null
}

wait_ready() {  # 等每個 server 真的回 HTTP（port 有開不代表 server 起來了，gateway 會先接連線）
  local r port name i ok failed=0
  while IFS= read -r r; do
    port="${r%%=*}"; name="${r#*=}"; ok=0
    for i in $(seq 60); do
      if curl -s -o /dev/null -m 2 "http://127.0.0.1:$port/mcp/stream"; then ok=1; break; fi
      [ "$(docker inspect -f '{{.State.Running}}' "$name")" = true ] || break
      sleep 0.5
    done
    if [ $ok = 0 ]; then
      failed=1; echo "=== $name not ready on port $port ===" >&2; docker logs --tail 10 "$name" >&2
    fi
  done < <(lab_ports)
  return $failed
}

case "${1:-}" in
  _phase) PHASE="$2"; lab "$3" ;;  # 內部用
  up)
    shift
    [ "${1:-}" = all ] && set -- "${ALL_LABS[@]}"
    [ $# -gt 0 ] || { echo "usage: $0 up <lab...|all>" >&2; exit 1; }
    check_upstream
    trap 'wait; exit 130' INT TERM  # 等手上的 docker 指令結束再走，免得 down 之後又冒出容器
    each_lab build "$@"
    docker image inspect "$GATEWAY_IMAGE" >/dev/null 2>&1 || docker pull -q "$GATEWAY_IMAGE" >/dev/null
    each_lab run "$@"
    start_gateway
    wait_ready
    ;;
  down)
    docker ps -aq --filter "name=^$PREFIX-" | xargs -r docker rm -f >/dev/null
    docker network ls -q --filter "name=^$PREFIX-net" | xargs -r docker network rm >/dev/null
    docker volume rm "$OUTBOX" >/dev/null 2>&1 || true
    echo "all $PREFIX-* containers removed" ;;
  ps) docker ps -a --filter "name=^$PREFIX-" --format '{{.Names}}\t{{.Status}}\t{{.Label "mcplab.port"}}' ;;
  isolation)
    # 從最危險的容器（Lab 08 漏洞版，等於任意指令執行）實際連一次外網和 Lab 04 的 DB，兩個都必須失敗
    db="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$PREFIX-xata-db")"
    docker exec "$PREFIX-08-vulnerable" python -c '
import socket, sys
leaks = 0
for name, host, port in (("internet", "1.1.1.1", 443), ("lab 04 database", sys.argv[1], 5432)):
    try:
        socket.create_connection((host, port), timeout=3).close()
        leaks += 1; print(f"isolation: {name} REACHABLE")
    except OSError as exc:
        print(f"isolation: {name} blocked ({exc})")
sys.exit(1 if leaks else 0)' "$db" ;;
  *) echo "usage: $0 up <lab...|all> | down | ps | isolation" >&2; exit 1 ;;
esac
