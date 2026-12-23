package io.agentiam.auth.account;

import io.agentiam.auth.contract.LoginSessions;
import io.agentiam.tla.TlaAction;
import java.util.List;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/** 계정의 가입과 조회. 상태는 {@code DelegationLifecycle}로만 바꾼다. */
@Component
class Accounts implements LoginSessions {

    private record Credentials(UUID memberId, String passwordHash, String status, int loginGeneration) {
    }

    private final JdbcClient jdbc;

    Accounts(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    /**
     * 이미 있는 이메일이면 아무것도 바꾸지 않는다. 부르는 쪽에도 알리지 않는다. 그때도 hash를 계산하므로 걸리는 시간도 비슷하다.
     *
     * @param email 정규화한 이메일
     */
    void register(String email, String password) {
        var hash = Passwords.ENCODER.encode(password);
        jdbc.sql("""
                INSERT INTO accounts (member_id, email, password_hash) VALUES (?, ?, ?)
                ON CONFLICT (email) DO NOTHING
                """).params(UUID.randomUUID(), email, hash).update();
    }

    /**
     * 로그인할 계정. 이름이 회원 ID이므로 로그인한 session의 {@code Authentication.getName()}도 회원 ID다.
     * 세대는 비밀번호와 함께 읽는다. 로그인하는 사이에 정지되면 그 session은 쓸 수 없다.
     * principal은 OAuth authorization과 함께 JSON으로 저장되므로 Spring Security의 {@link User}를 그대로 쓴다.
     */
    @TlaAction("R13.Login")
    UserDetails loadForLogin(String emailInput) {
        return Email.normalize(emailInput)
                .flatMap(email -> jdbc.sql(
                        "SELECT member_id, password_hash, status, login_generation FROM accounts WHERE email = ?")
                        .param(email).query(Credentials.class).optional())
                .map(account -> User.withUsername(account.memberId().toString())
                        .password(account.passwordHash())
                        .disabled(!account.status().equals("ACTIVE"))
                        .authorities(List.of(LoginSessions.generation(account.loginGeneration())))
                        .build())
                .orElseThrow(() -> new UsernameNotFoundException("계정이 없다"));
    }

    @Override
    @TlaAction("R13.Manage")
    public boolean accepts(Authentication login) {
        return accepts(login, "");
    }

    @Override
    @Transactional(propagation = Propagation.MANDATORY)
    public boolean lockIfAccepted(Authentication login) {
        return accepts(login, " FOR NO KEY UPDATE");
    }

    private boolean accepts(Authentication login, String lock) {
        return jdbc.sql("SELECT login_generation FROM accounts WHERE member_id = ? AND status = 'ACTIVE'" + lock)
                .param(UUID.fromString(login.getName())).query(Integer.class).optional()
                .filter(current -> LoginSessions.generationOf(login).equals(List.of(LoginSessions.generation(current))))
                .isPresent();
    }
}
