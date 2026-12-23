package io.agentiam.auth.exchange;

import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import io.agentiam.api.PolicyDecision.Reason;
import io.agentiam.auth.contract.DelegationGuard;
import io.agentiam.security.ActorContext;
import io.agentiam.security.Audiences;
import io.agentiam.security.Scopes;
import io.agentiam.security.ServiceClients;
import io.agentiam.security.TokenClaims;
import io.agentiam.security.TokenKind;
import io.agentiam.tla.TlaAction;
import io.agentiam.tla.TlaConstant;
import io.agentiam.tla.TlaVariable;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.Assert;

/** 위임을 잠근 채 확인하고 서명한다. 철회는 이 트랜잭션이 끝나야 커밋되므로, 철회 뒤에 서명된 토큰은 없다(R11). */
@Component
class InternalTokenIssuer {

    /** 계약의 {@code expires_in} 최댓값(Q14). */
    private static final Duration MAX_TTL = Duration.ofSeconds(60);
    /** 이보다 짧으면 초 단위로 버린 뒤 1초가 남지 않아 항상 거절된다. */
    private static final Duration MIN_TTL = Duration.ofSeconds(2);

    private final DelegationGuard guard;
    private final JwtEncoder encoder;
    private final String issuer;

    @TlaConstant("R06.Ttl")
    private final Duration ttl;

    InternalTokenIssuer(DelegationGuard guard, JWKSource<SecurityContext> keys,
            @Value("${agent-iam.issuer}") String issuer, @Value("${agent-iam.ttl.internal-token}") Duration ttl) {
        Assert.isTrue(ttl.compareTo(MIN_TTL) >= 0 && ttl.compareTo(MAX_TTL) <= 0,
                "agent-iam.ttl.internal-token은 2초 이상 60초 이하여야 한다");
        this.guard = guard;
        // bean으로 만들지 않는다. 다른 grant의 발급에 끼어들지 않게 한다.
        this.encoder = new NimbusJwtEncoder(keys);
        this.issuer = issuer;
        this.ttl = ttl;
    }

    /**
     * @param mcpToken {@link TokenKind#MCP}로 검증한 토큰
     * @param callerScopes 교환을 부른 서비스에 등록된 scope
     * @throws ExchangeDeniedException 위임이 허용하지 않을 때
     * @throws BadJwtException MCP 토큰이 만료되었을 때. 검증할 때는 시계 오차만큼 늦게까지 통과한다
     */
    @Transactional
    @TlaAction({"R05.ExchangeToken", "R06.ExchangeToken"})
    public OAuth2AccessToken exchange(Jwt mcpToken, Set<String> callerScopes, Set<String> requested) {
        var actor = TokenKind.MCP.actor(mcpToken);
        var grant = guard.lock(actor.delegationId())
                .orElseThrow(() -> new ExchangeDeniedException(Reason.DELEGATION_NOT_FOUND));
        if (!sameIdentity(actor, grant)) {
            throw new ExchangeDeniedException(Reason.IDENTITY_MISMATCH);
        }
        if (!grant.valid()) {
            throw new ExchangeDeniedException(grant.reason());
        }
        var scopes = narrow(TokenClaims.scopes(mcpToken), grant.scopes(), callerScopes, requested);
        if (scopes.isEmpty() || !scopes.equals(requested)) {
            throw new ExchangeDeniedException(Reason.SCOPE_NOT_GRANTED);
        }
        var expiresAt = expiry(grant.checkedAt(), ttl, mcpToken.getExpiresAt(), grant.expiresAt());
        // 1초도 남지 않으면 계약의 expires_in(1 이상)을 채울 수 없으므로 만료된 것으로 본다.
        if (expiresAt.isBefore(grant.checkedAt().plusSeconds(1))) {
            if (mcpToken.getExpiresAt().isAfter(grant.expiresAt())) {
                throw new ExchangeDeniedException(Reason.DELEGATION_EXPIRED);
            }
            throw new BadJwtException("MCP 토큰이 만료되었다");
        }
        return sign(actor, scopes, grant.checkedAt(), expiresAt);
    }

    private static boolean sameIdentity(ActorContext actor, DelegationGuard.Locked grant) {
        return actor.memberId().equals(grant.memberId())
                && actor.clientId().equals(grant.clientId())
                && actor.connectionId().equals(grant.connectionId())
                && actor.delegationId().equals(grant.delegationId());
    }

    /** 네 집합의 교집합. 서비스 scope는 네 곳에 모두 있어도 넣지 않는다. */
    @TlaVariable("R05.internal")
    static Set<String> narrow(
            @TlaVariable("R05.external") Set<String> external, @TlaVariable("R05.delegated") Set<String> delegated,
            @TlaVariable("R05.caller") Set<String> caller, @TlaVariable("R05.requested") Set<String> requested) {
        var scopes = new LinkedHashSet<>(requested);
        scopes.retainAll(external);
        scopes.retainAll(delegated);
        scopes.retainAll(caller);
        scopes.retainAll(Scopes.ALL);
        return scopes;
    }

    /** 셋 중 가장 이른 때. JWT의 시각은 초 단위라서 늦어지지 않도록 버린다. */
    @TlaVariable("R06.issued")
    static Instant expiry(
            @TlaVariable("R06.now") Instant now, Duration ttl, @TlaVariable("R06.mcpExp") Instant mcpExpiry,
            @TlaVariable("R06.dlgExp") Instant delegationExpiry) {
        var earliest = now.plus(ttl);
        for (var limit : List.of(mcpExpiry, delegationExpiry)) {
            earliest = limit.isBefore(earliest) ? limit : earliest;
        }
        return earliest.truncatedTo(ChronoUnit.SECONDS);
    }

    private OAuth2AccessToken sign(ActorContext actor, Set<String> scopes, Instant issuedAt, Instant expiresAt) {
        var claims = JwtClaimsSet.builder()
                .issuer(issuer)
                .subject(actor.memberId().toString())
                .audience(List.of(Audiences.MEMBER_API))
                .id(UUID.randomUUID().toString())
                .issuedAt(issuedAt.truncatedTo(ChronoUnit.SECONDS))
                .expiresAt(expiresAt)
                .claim(TokenClaims.PRINCIPAL_TYPE, TokenKind.INTERNAL.principalType().claim())
                .claim(TokenClaims.CLIENT_ID, ServiceClients.MCP)
                .claim(TokenClaims.ORIGIN_CLIENT_ID, actor.clientId())
                .claim(TokenClaims.CONNECTION_ID, actor.connectionId().toString())
                .claim(TokenClaims.DELEGATION_ID, actor.delegationId().toString())
                .claim(TokenClaims.SCOPE, String.join(" ", scopes))
                .claim(TokenClaims.ACT, Map.of("sub", ServiceClients.MCP))
                .build();
        var token = encoder.encode(JwtEncoderParameters.from(JwsHeader.with(SignatureAlgorithm.RS256).build(), claims));
        // 응답의 expires_in은 이 두 시각의 차이다. 버리지 않은 발급 시각을 써야 실제보다 길게 알리지 않는다.
        return new OAuth2AccessToken(
                OAuth2AccessToken.TokenType.BEARER, token.getTokenValue(), issuedAt, expiresAt, scopes);
    }
}
