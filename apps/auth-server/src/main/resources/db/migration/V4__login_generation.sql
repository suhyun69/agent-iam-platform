-- 정지할 때마다 오른다. 로그인 session은 로그인할 때의 값을 가지므로, 값이 다르면 정지 전의 session이다(R13, Q20).
ALTER TABLE accounts ADD COLUMN login_generation integer NOT NULL DEFAULT 0;
