#!/usr/bin/env bash
# 떠 있는 Compose 스택의 health와 schema 격리를 확인한다.
set -u
cd "$(dirname "$0")" || exit 2
compose() { docker compose -f compose.yaml "$@"; }
failed=0
ok() { echo "OK   $1"; }
fail() { echo "FAIL $1"; failed=1; }

for svc in postgres auth-server member-api mcp-server gateway; do
  id=$(compose ps -q "$svc")
  state=$([ -n "$id" ] && docker inspect -f '{{.State.Health.Status}}' "$id" || echo 없음)
  [ "$state" = healthy ] && ok "$svc health" || fail "$svc health: $state"
done

sql() { # role, 비밀번호, SQL
  compose exec -T -e PGPASSWORD="$2" postgres psql -h 127.0.0.1 -v ON_ERROR_STOP=1 -U "$1" -d agentiam -tAc "$3" 2>&1
}
isolated() { # role, 비밀번호, 남의 role, 남의 비밀번호
  sql "$3" "$4" "CREATE TABLE IF NOT EXISTS $3.isolation_check (n int)" >/dev/null || fail "$3 role이 자기 schema를 쓰지 못한다"
  for stmt in "SELECT * FROM $3.isolation_check" "INSERT INTO $3.isolation_check VALUES (1)" "CREATE TABLE $3.intruder (n int)"; do
    out=$(sql "$1" "$2" "$stmt")
    case "$out" in
      *"permission denied for schema $3"*) ok "$1 role 거절: $stmt" ;;
      *) fail "$1 role이 막히지 않았다: $stmt → $out" ;;
    esac
  done
  sql "$3" "$4" "DROP TABLE $3.isolation_check" >/dev/null
}
isolated iam local-only-iam member local-only-member
isolated member local-only-member iam local-only-iam

exit $failed
