-- 설계서 §5의 iam schema. 시각은 모두 이 DB의 시계를 쓴다(Q13).

CREATE TABLE accounts (
    member_id     uuid PRIMARY KEY,
    email         text        NOT NULL,
    password_hash text        NOT NULL,
    status        text        NOT NULL DEFAULT 'ACTIVE',
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT accounts_email_key UNIQUE (email),
    CONSTRAINT accounts_email_normalized CHECK (email = lower(btrim(email)) AND email <> ''),
    CONSTRAINT accounts_status CHECK (status IN ('ACTIVE', 'DISABLED'))
);

CREATE TABLE connections (
    connection_id        uuid PRIMARY KEY,
    member_id            uuid         NOT NULL REFERENCES accounts,
    registered_client_id varchar(100) NOT NULL REFERENCES oauth2_registered_client (id),
    status               text         NOT NULL DEFAULT 'ACTIVE',
    created_at           timestamptz  NOT NULL DEFAULT now(),
    disconnected_at      timestamptz,
    CONSTRAINT connections_status CHECK (status IN ('ACTIVE', 'DISCONNECTED')),
    CONSTRAINT connections_ended CHECK ((status = 'ACTIVE') = (disconnected_at IS NULL))
);
CREATE INDEX connections_member_idx ON connections (member_id, status);

CREATE TABLE delegations (
    delegation_id uuid PRIMARY KEY,
    connection_id uuid        NOT NULL REFERENCES connections,
    status        text        NOT NULL DEFAULT 'ACTIVE',
    version       integer     NOT NULL DEFAULT 1,
    created_at    timestamptz NOT NULL DEFAULT now(),
    expires_at    timestamptz NOT NULL,
    ended_at      timestamptz,
    end_reason    text,
    CONSTRAINT delegations_one_per_connection UNIQUE (connection_id), -- R12, Q4
    CONSTRAINT delegations_status CHECK (status IN ('ACTIVE', 'REVOKED', 'EXPIRED')),
    CONSTRAINT delegations_ended CHECK (
        (status = 'ACTIVE') = (ended_at IS NULL) AND (status = 'ACTIVE') = (end_reason IS NULL)),
    CONSTRAINT delegations_expiry CHECK (expires_at > created_at)
);
CREATE INDEX delegations_expiry_idx ON delegations (expires_at) WHERE status = 'ACTIVE';

CREATE TABLE delegation_scopes (
    delegation_id uuid NOT NULL REFERENCES delegations,
    scope         text NOT NULL,
    PRIMARY KEY (delegation_id, scope)
);

-- OAuth authorization과 위임을 일대일로 잇는다(R03).
CREATE TABLE grant_bindings (
    oauth_authorization_id varchar(100) PRIMARY KEY REFERENCES oauth2_authorization (id),
    delegation_id          uuid NOT NULL REFERENCES delegations,
    CONSTRAINT grant_bindings_one_per_delegation UNIQUE (delegation_id)
);

-- 교체되어 더는 쓸 수 없는 refresh token. 다시 오면 재사용으로 판정한다(R19). 원문 대신 SHA-256만 둔다.
CREATE TABLE spent_refresh_tokens (
    token_hash             bytea PRIMARY KEY,
    oauth_authorization_id varchar(100) NOT NULL REFERENCES oauth2_authorization (id),
    spent_at               timestamptz  NOT NULL DEFAULT now(),
    CONSTRAINT spent_refresh_tokens_hash CHECK (octet_length(token_hash) = 32)
);

-- 거절된 요청의 ID는 존재하지 않을 수 있으므로 FK를 두지 않는다.
CREATE TABLE auth_audit_events (
    event_id      uuid PRIMARY KEY,
    type          text        NOT NULL,
    member_id     uuid,
    client_id     text,
    connection_id uuid,
    delegation_id uuid,
    reason_code   text,
    trace_id      text,
    occurred_at   timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT auth_audit_events_type CHECK (type IN (
        'DELEGATION_CREATED', 'DELEGATION_ENDED', 'CONSENT_DENIED', 'POLICY_DENIED',
        'ACCOUNT_DISABLED', 'ACCOUNT_ENABLED')),
    CONSTRAINT auth_audit_events_delegation CHECK (
        type NOT IN ('DELEGATION_CREATED', 'DELEGATION_ENDED') OR delegation_id IS NOT NULL)
);
-- 위임의 생성과 종료는 각각 한 건만 남는다(R16).
CREATE UNIQUE INDEX auth_audit_events_lifecycle_key ON auth_audit_events (delegation_id, type)
    WHERE type IN ('DELEGATION_CREATED', 'DELEGATION_ENDED');
CREATE INDEX auth_audit_events_member_idx ON auth_audit_events (member_id, occurred_at DESC);
