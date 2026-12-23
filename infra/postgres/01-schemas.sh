#!/bin/sh
# 서비스마다 role과 schema를 하나씩 만들고 서로의 schema를 막는다. 테이블은 각 앱의 migration이 만든다.
# DB를 처음 만들 때 한 번만 실행된다.
set -eu

psql -v ON_ERROR_STOP=1 -v db="$POSTGRES_DB" -v iam_password="$IAM_DB_PASSWORD" -v member_password="$MEMBER_DB_PASSWORD" \
  --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'
CREATE ROLE iam LOGIN PASSWORD :'iam_password';
CREATE ROLE member LOGIN PASSWORD :'member_password';

REVOKE ALL ON DATABASE :"db" FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT CONNECT ON DATABASE :"db" TO iam, member;

CREATE SCHEMA iam AUTHORIZATION iam;
CREATE SCHEMA member AUTHORIZATION member;
ALTER ROLE iam SET search_path = iam;
ALTER ROLE member SET search_path = member;
SQL
