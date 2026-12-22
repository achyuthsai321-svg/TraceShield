#!/bin/sh
# Use only with an isolated disposable test cluster and a fresh empty source database.
set -eu
: "${PGHOST:?set PGHOST}" "${PGUSER:?set PGUSER}" "${PGDATABASE:?empty test database required}" "${TS_TEST_DB:?SQLAlchemy URL for that same test database}"
dump=$(mktemp)
dest="ts_restore_$$"
trap 'rm -f "$dump"' EXIT
cd backend
python -m pytest -q
pg_dump -Fc -f "$dump"
createdb "$dest"
pg_restore -e -d "$dest" "$dump"
python - "$dest" <<'PY'
import sys,psycopg
def read(**kw):
 with psycopg.connect(**kw) as c:
  return c.execute('select * from records order by scope,kind,key').fetchall()
a=read()
assert a and a==read(dbname=sys.argv[1])
print('Matched',len(a),'rows including blobs')
PY
echo "Kept restored database $dest for review"
