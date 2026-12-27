#!/usr/bin/env bash
# Linux only. Supply absolute paths to the service binaries. No existing database is used.
set -euo pipefail
: "${OPENSEARCH_HOME:?path to extracted opensearch}" "${REDIS_SERVER:?path to redis-server}"
cd "$(dirname "$0")/../backend"
work=$(mktemp -d)
pids=()
cleanup(){ for pid in "${pids[@]}";do kill "$pid" 2>/dev/null || true;done; }
trap cleanup EXIT
echo "Disposable service logs in $work" >&2
for port in 18188 19288 16388; do if (echo >/dev/tcp/127.0.0.1/$port) 2>/dev/null; then exit 2;fi; done
export DATABASE_URL="sqlite:///$work/lab.db" SEARCH_URL=http://127.0.0.1:19288 BROKER=redis://127.0.0.1:16388/0 TS_DISPOSABLE=yes
export TS_L1_PASSWORD=$(python -c 'import secrets;print(secrets.token_urlsafe(32))')
export TS_L2_PASSWORD="$TS_L1_PASSWORD" TS_ADMIN_PASSWORD="$TS_L1_PASSWORD" TS_MANAGER_PASSWORD="$TS_L1_PASSWORD"
export OPENSEARCH_JAVA_OPTS="-Xms512m -Xmx512m -XX:ActiveProcessorCount=3"
"$OPENSEARCH_HOME/bin/opensearch" -Epath.data="$work/search" -Epath.logs="$work/log" -Enetwork.host=127.0.0.1 -Ehttp.port=19288 -Ediscovery.type=single-node -Eplugins.security.disabled=true >"$work/search.log" 2>&1 & pids+=($!)
"$REDIS_SERVER" --port 16388 --bind 127.0.0.1 --dir "$work" >"$work/redis.log" 2>&1 & pids+=($!)
python -m uvicorn app.main:app --host 127.0.0.1 --port 18188 >"$work/api.log" 2>&1 & pids+=($!)
python -m celery -A app.worker:app worker --pool=solo --loglevel=INFO >"$work/worker.log" 2>&1 & pids+=($!)
for i in $(seq 1 120); do
 kill -0 "${pids[@]}" || { tail "$work"/*.log >&2;exit 1; }
 if curl --noproxy '*' -sf "$SEARCH_URL" >/dev/null && curl --noproxy '*' -sf http://127.0.0.1:18188/health >/dev/null;then break;fi
 sleep 1
done
curl --noproxy '*' -sf "$SEARCH_URL" >/dev/null
python load_lab.py "${1:-12}" "${2:-1000}"
