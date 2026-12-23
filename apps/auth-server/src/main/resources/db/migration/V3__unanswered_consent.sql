-- 동의 화면에서 답하지 않은 요청을 지울 때를 정한다(Q19). 라이브러리의 스키마에는 이 행을 만든 시각이 없다.
ALTER TABLE oauth2_authorization ADD COLUMN created_at timestamptz NOT NULL DEFAULT now();
CREATE INDEX oauth2_authorization_unanswered_idx ON oauth2_authorization (created_at)
    WHERE authorization_code_value IS NULL;
