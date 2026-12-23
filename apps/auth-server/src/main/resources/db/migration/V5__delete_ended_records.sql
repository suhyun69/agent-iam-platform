-- 끝난 위임의 인증 기록을 지울 때 쓴다(R19, Q22). 없으면 행을 지울 때마다 쓴 토큰을 모두 읽는다.
CREATE INDEX spent_refresh_tokens_authorization_idx ON spent_refresh_tokens (oauth_authorization_id);
