-- 설계서 §5의 member schema. member_id는 Auth가 발급한 ID이며 schema를 넘는 FK는 두지 않는다.

CREATE TABLE member_profiles (
    member_id    uuid PRIMARY KEY, -- 회원당 하나(R17)
    display_name text        NOT NULL,
    version      bigint      NOT NULL DEFAULT 1,
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT member_profiles_display_name CHECK (
        char_length(display_name) BETWEEN 1 AND 50 AND display_name = btrim(display_name))
);

-- 커밋된 변경의 결과만 저장한다(Q12). 지우지 않는다(Q9).
CREATE TABLE idempotency_requests (
    member_id       uuid        NOT NULL,
    principal_key   text        NOT NULL, -- 위임 요청은 연결 ID, 웹 요청은 client ID(Q10)
    operation       text        NOT NULL,
    idempotency_key text        NOT NULL,
    request_hash    bytea       NOT NULL,
    result          jsonb       NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (member_id, principal_key, operation, idempotency_key), -- R14
    CONSTRAINT idempotency_requests_key CHECK (char_length(idempotency_key) BETWEEN 1 AND 128),
    CONSTRAINT idempotency_requests_hash CHECK (octet_length(request_hash) = 32)
);

CREATE TABLE member_audit_events (
    event_id        uuid PRIMARY KEY,
    action          text        NOT NULL,
    outcome         text        NOT NULL,
    reason_code     text,
    member_id       uuid        NOT NULL,
    principal_type  text        NOT NULL,
    client_id       text        NOT NULL,
    connection_id   uuid,
    delegation_id   uuid,
    target_id       uuid        NOT NULL,
    profile_version bigint,     -- 성공한 변경이 만든 버전
    decision_id     uuid,       -- Auth의 인가 결정. 응답을 받지 못했으면 비어 있다
    token_jti       text,
    trace_id        text,
    occurred_at     timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT member_audit_events_action CHECK (action IN ('PROFILE_READ', 'PROFILE_UPDATE')),
    CONSTRAINT member_audit_events_outcome CHECK (outcome IN ('SUCCESS', 'DENIED')),
    CONSTRAINT member_audit_events_principal CHECK (
        (principal_type = 'member' AND connection_id IS NULL AND delegation_id IS NULL)
        OR (principal_type = 'delegated_connection' AND connection_id IS NOT NULL AND delegation_id IS NOT NULL)),
    -- 성공한 실행에는 인가 결정이 있다(R07).
    CONSTRAINT member_audit_events_decision CHECK (outcome <> 'SUCCESS' OR decision_id IS NOT NULL),
    CONSTRAINT member_audit_events_version CHECK (
        (action = 'PROFILE_UPDATE' AND outcome = 'SUCCESS') = (profile_version IS NOT NULL))
);
-- 변경 하나에 성공 감사는 한 건이다(R15).
CREATE UNIQUE INDEX member_audit_events_update_key ON member_audit_events (target_id, profile_version)
    WHERE profile_version IS NOT NULL;
CREATE INDEX member_audit_events_member_idx ON member_audit_events (member_id, occurred_at DESC);
