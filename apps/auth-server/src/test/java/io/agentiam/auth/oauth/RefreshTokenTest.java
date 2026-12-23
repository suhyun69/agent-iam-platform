package io.agentiam.auth.oauth;

import static io.agentiam.auth.oauth.OAuthDriver.refresh;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.agentiam.auth.contract.DelegationLifecycle;
import io.agentiam.auth.contract.EndReason;
import io.agentiam.auth.oauth.OAuthDriver.Reply;
import io.agentiam.security.Scopes;
import io.agentiam.security.TokenClaims;
import io.agentiam.security.TokenKind;
import io.agentiam.test.DbFaults;
import io.agentiam.test.Race;
import io.agentiam.tla.TlaInvariant;
import java.util.List;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.FutureTask;
import javax.sql.DataSource;
import org.junit.jupiter.api.RepeatedTest;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.scheduling.config.ScheduledTaskHolder;
import org.springframework.transaction.support.TransactionTemplate;

@OAuthTest
class RefreshTokenTest {

    @Autowired
    OAuthDriver oauth;

    @Autowired
    DelegationLifecycle lifecycle;

    @Autowired
    TransactionTemplate transaction;

    @Autowired
    DataSource dataSource;

    @Autowired
    List<ScheduledTaskHolder> schedules;

    @Test
    void 쓸_때마다_바뀌고_같은_위임의_토큰을_준다() throws Exception {
        var member = oauth.grants.member();
        var first = oauth.connect(member);
        var second = oauth.token(refresh(first.refresh()));
        var third = oauth.token(refresh(second.refresh()));

        assertThat(Set.of(first.refresh(), second.refresh(), third.refresh())).hasSize(3);
        assertThat(oauth.delegationOf(third)).isEqualTo(oauth.delegationOf(first));
        oauth.grants.assertActive(oauth.delegationOf(third));
        assertThat(oauth.rows(member)).containsExactly(1, 1, 1, 1);
        // 옛 token의 원문은 DB에 남지 않는다.
        assertThat(oauth.jdbc.queryForObject("""
                SELECT count(*) FROM spent_refresh_tokens s JOIN oauth2_authorization a ON a.id = s.oauth_authorization_id
                WHERE a.principal_name = ? AND s.token_hash IN (sha256(convert_to(?, 'UTF8')), sha256(convert_to(?, 'UTF8')))
                """, Integer.class, member.toString(), first.refresh(), second.refresh())).isEqualTo(2);
    }

    @Test
    @TlaInvariant("R19.ReuseEndsGrant")
    void 옛_token이_다시_오면_거절하고_위임을_끝낸다() throws Exception {
        var first = oauth.connect(oauth.grants.member());
        var delegation = oauth.delegationOf(first);
        var second = oauth.token(refresh(first.refresh()));

        oauth.token(refresh(first.refresh())).assertRejected("invalid_grant");

        oauth.grants.assertEnded(delegation, "REVOKED", "REFRESH_TOKEN_REUSED");
        // 지금 token을 가진 쪽도 더는 받지 못한다.
        oauth.token(refresh(second.refresh())).assertRejected("invalid_grant");
    }

    @Test
    @TlaInvariant("R19.ReuseEndsGrant")
    void 같은_token을_동시에_쓰면_한_번만_발급하고_위임을_끝낸다() throws Exception {
        var first = oauth.connect(oauth.grants.member());

        var replies = Race.run(10, () -> oauth.token(refresh(first.refresh())));

        assertThat(replies).allMatch(Race.Outcome::succeeded);
        assertThat(replies.stream().map(Race.Outcome::value).filter(Reply::issued)).hasSize(1);
        oauth.grants.assertEnded(oauth.delegationOf(first), "REVOKED", "REFRESH_TOKEN_REUSED");
    }

    @Test
    @TlaInvariant("R19.ReuseEndsGrant")
    void 기록을_정리한_뒤에도_옛_token은_거절되고_살아_있는_위임을_끝낸다() throws Exception {
        var live = oauth.connect(oauth.grants.member());
        oauth.token(refresh(live.refresh()));
        var ended = oauth.connect(oauth.grants.member());
        var last = oauth.token(refresh(ended.refresh()));
        oauth.revoke("claude-code", last.refresh());
        oauth.jdbc.update("""
                UPDATE oauth2_authorization SET authorization_code_issued_at = now() - interval '10 minutes',
                    authorization_code_expires_at = now() - interval '5 minutes'
                WHERE authorization_code_value IS NOT NULL
                """);

        runScheduled("deleteEnded");

        for (var token : List.of(ended.refresh(), last.refresh())) {
            oauth.token(refresh(token)).assertRejected("invalid_grant");
            assertThat(oauth.revoke("claude-code", token).status()).isEqualTo(200);
        }
        oauth.grants.assertEnded(oauth.delegationOf(ended), "REVOKED", "CLIENT_REVOKED");
        oauth.token(refresh(live.refresh())).assertRejected("invalid_grant");
        oauth.grants.assertEnded(oauth.delegationOf(live), "REVOKED", "REFRESH_TOKEN_REUSED");
    }

    /** 1분을 기다리는 대신, 등록된 주기 작업을 바로 돌린다. */
    private void runScheduled(String method) {
        var tasks = schedules.stream().flatMap(holder -> holder.getScheduledTasks().stream())
                .filter(task -> task.toString().endsWith("." + method)).toList();
        assertThat(tasks).hasSize(1);
        tasks.getFirst().getTask().getRunnable().run();
    }

    @Test
    void 재사용으로_위임을_끝내지_못하면_거절했다고_답하지_않는다() throws Exception {
        var first = oauth.connect(oauth.grants.member());
        oauth.token(refresh(first.refresh()));

        try (var ignored = DbFaults.crashOnInsert(dataSource, "auth_audit_events")) {
            assertThatThrownBy(() -> oauth.token(refresh(first.refresh())));
        }
        oauth.grants.assertActive(oauth.delegationOf(first));

        oauth.token(refresh(first.refresh())).assertRejected("invalid_grant");
        oauth.grants.assertEnded(oauth.delegationOf(first), "REVOKED", "REFRESH_TOKEN_REUSED");
    }

    @Test
    void 다른_client가_낸_token으로는_남의_위임을_끝낼_수_없다() throws Exception {
        var first = oauth.connect(oauth.grants.member());
        var second = oauth.token(refresh(first.refresh()));

        for (var token : List.of(first.refresh(), second.refresh())) {
            var form = refresh(token);
            form.put("client_id", "web");
            oauth.token(form).assertRejected("invalid_grant");
            form.remove("client_id");
            oauth.token(form, "svc-mcp", "local-only-svc-mcp").assertRejected("invalid_grant");
        }

        oauth.grants.assertActive(oauth.delegationOf(first));
        assertThat(oauth.token(refresh(second.refresh())).issued()).isTrue();
    }

    @RepeatedTest(10)
    @TlaInvariant("R11.NoRefreshAfterInvalid")
    void 철회와_동시에_refresh해도_철회_뒤에는_발급되지_않는다() throws Exception {
        var first = oauth.connect(oauth.grants.member());
        var delegation = oauth.delegationOf(first);

        List<Callable<Reply>> requests = List.of(
                () -> oauth.token(refresh(first.refresh())),
                () -> oauth.revoke("claude-code", first.access()));
        var replies = Race.run(requests);

        assertThat(replies).allMatch(Race.Outcome::succeeded);
        assertThat(replies.get(1).value().status()).isEqualTo(200);
        oauth.grants.assertEnded(delegation, "REVOKED", "CLIENT_REVOKED");
        // 먼저 발급되었더라도 그 token으로 이어 갈 수 없다.
        var refreshed = replies.getFirst().value();
        oauth.token(refresh(refreshed.issued() ? refreshed.refresh() : first.refresh())).assertRejected("invalid_grant");
    }

    @Test
    @TlaInvariant("R11.NoRefreshAfterInvalid")
    void 커밋되기_직전의_철회를_기다렸다가_거절한다() throws Exception {
        var first = oauth.connect(oauth.grants.member());
        var delegation = oauth.delegationOf(first);
        var refresh = new FutureTask<>(() -> oauth.token(refresh(first.refresh())));

        transaction.executeWithoutResult(status -> {
            lifecycle.end(delegation.delegationId(), EndReason.CLIENT_REVOKED);
            Thread.startVirtualThread(refresh);
            oauth.grants.awaitLockWait();
        });

        refresh.get().assertRejected("invalid_grant");
        oauth.grants.assertEnded(delegation, "REVOKED", "CLIENT_REVOKED");
    }

    @Test
    @TlaInvariant({"R11.NoRefreshAfterInvalid", "R09.TerminalIsFinal"})
    void 정지되거나_만료된_위임은_refresh로_되살아나지_않는다() throws Exception {
        var member = oauth.grants.member();
        var disabled = oauth.connect(member);
        lifecycle.disableAccount(member);
        lifecycle.enableAccount(member);
        oauth.token(refresh(disabled.refresh())).assertRejected("invalid_grant");
        assertThat(oauth.grants.state(oauth.delegationOf(disabled)).delegation()).isEqualTo("REVOKED");

        // 만료 표시는 아직이지만 기한은 지났다.
        var expired = oauth.connect(oauth.grants.member());
        oauth.grants.expireDelegation(oauth.delegationOf(expired));
        oauth.token(refresh(expired.refresh())).assertRejected("invalid_grant");
    }

    @Test
    void 교체를_저장하다_DB_연결이_끊기면_옛_token을_그대로_쓸_수_있다() throws Exception {
        var member = oauth.grants.member();
        var first = oauth.connect(member);

        try (var ignored = oauth.crashOnTokenSave(member)) {
            assertThatThrownBy(() -> oauth.token(refresh(first.refresh())));
        }

        assertThat(oauth.token(refresh(first.refresh())).issued()).isTrue();
        oauth.grants.assertActive(oauth.delegationOf(first));
    }

    @Test
    void 거절된_refresh는_token을_쓰지_않는다() throws Exception {
        var first = oauth.connect(oauth.grants.member());
        var wrongResource = refresh(first.refresh());
        wrongResource.put("resource", "urn:service:member-api");
        var wrongScope = refresh(first.refresh());
        wrongScope.put("scope", "policy:check");

        oauth.token(wrongResource).assertRejected("invalid_target");
        oauth.token(wrongScope).assertRejected("invalid_scope");

        var narrowed = refresh(first.refresh());
        narrowed.put("scope", Scopes.MEMBER_READ);
        narrowed.put("resource", OAuthDriver.MCP);
        var jwt = oauth.verify(oauth.token(narrowed).access(), TokenKind.MCP, OAuthDriver.MCP);
        assertThat(TokenClaims.scopes(jwt)).isEqualTo(Set.of(Scopes.MEMBER_READ));
    }
}
