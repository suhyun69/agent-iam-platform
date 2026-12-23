package io.agentiam.auth.oauth;

import static io.agentiam.auth.oauth.OAuthDriver.refresh;
import static io.agentiam.auth.oauth.OAuthDriver.webExchange;
import static io.agentiam.auth.oauth.OAuthDriver.webRequest;
import static org.assertj.core.api.Assertions.assertThat;

import io.agentiam.test.TestTokens;
import io.agentiam.tla.TlaInvariant;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

@OAuthTest
class TokenRevocationTest {

    @Autowired
    OAuthDriver oauth;

    @Test
    void access_token과_refresh_token_어느_것으로도_위임을_끝낸다() throws Exception {
        var byAccess = oauth.connect(oauth.grants.member());
        var byRefresh = oauth.connect(oauth.grants.member());

        assertThat(oauth.revoke("claude-code", byAccess.access()).status()).isEqualTo(200);
        assertThat(oauth.revoke("claude-code", byRefresh.refresh()).status()).isEqualTo(200);

        for (var reply : List.of(byAccess, byRefresh)) {
            oauth.grants.assertEnded(oauth.delegationOf(reply), "REVOKED", "CLIENT_REVOKED");
            oauth.token(refresh(reply.refresh())).assertRejected("invalid_grant");
        }
    }

    @Test
    void 이미_교체된_토큰으로도_위임을_끝낸다() throws Exception {
        var oldAccess = oauth.connect(oauth.grants.member());
        oauth.token(refresh(oldAccess.refresh()));
        var oldRefresh = oauth.connect(oauth.grants.member());
        oauth.token(refresh(oldRefresh.refresh()));

        assertThat(oauth.revoke("claude-code", oldAccess.access()).status()).isEqualTo(200);
        assertThat(oauth.revoke("claude-code", oldRefresh.refresh()).status()).isEqualTo(200);

        oauth.grants.assertEnded(oauth.delegationOf(oldAccess), "REVOKED", "CLIENT_REVOKED");
        oauth.grants.assertEnded(oauth.delegationOf(oldRefresh), "REVOKED", "CLIENT_REVOKED");
    }

    @Test
    @TlaInvariant("R09.TerminalIsFinal")
    void 끝난_위임을_다시_철회해도_성공이고_바뀌지_않는다() throws Exception {
        var reply = oauth.connect(oauth.grants.member());
        oauth.revoke("claude-code", reply.access());
        var ended = oauth.grants.state(oauth.delegationOf(reply));

        assertThat(oauth.revoke("claude-code", reply.access()).status()).isEqualTo(200);
        assertThat(oauth.revoke("claude-code", reply.refresh()).status()).isEqualTo(200);

        assertThat(oauth.grants.state(oauth.delegationOf(reply))).isEqualTo(ended);
    }

    @Test
    void 다른_client의_토큰은_철회할_수_없다() throws Exception {
        var reply = oauth.connect(oauth.grants.member());

        oauth.revoke("web", reply.access()).assertRejected("invalid_client");
        oauth.revoke("web", reply.refresh()).assertRejected("invalid_client");
        oauth.revoke("unknown", reply.refresh()).assertRejected("invalid_client");
        oauth.revoke("svc-mcp", reply.refresh()).assertRejected("invalid_client");

        oauth.grants.assertActive(oauth.delegationOf(reply));
    }

    @Test
    void 모르는_토큰은_성공이고_위조한_토큰은_아무것도_바꾸지_않는다() throws Exception {
        var member = oauth.grants.member();
        var delegation = oauth.delegationOf(oauth.connect(member));
        var forged = new TestTokens().mcp(member, delegation.connectionId(), delegation.delegationId(),
                "member:read", claims -> { });

        assertThat(oauth.revoke("claude-code", "unknown").status()).isEqualTo(200);
        assertThat(oauth.revoke("claude-code", forged.getTokenValue()).status()).isEqualTo(200);

        oauth.grants.assertActive(delegation);
    }

    @Test
    void 위임이_없는_웹_토큰은_철회했다고_답하지_않는다() throws Exception {
        var reply = oauth.token(webExchange(oauth.code(oauth.grants.member(), webRequest())));

        oauth.revoke("web", reply.access()).assertRejected("unsupported_token_type");
    }
}
