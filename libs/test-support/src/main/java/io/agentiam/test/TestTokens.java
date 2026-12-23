package io.agentiam.test;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import io.agentiam.security.Audiences;
import io.agentiam.security.ServiceClients;
import io.agentiam.security.TokenClaims;
import io.agentiam.security.TokenKind;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.Consumer;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;

/** Auth 대신 토큰을 발급한다. 기본값은 유효한 토큰이고, 마지막 인자로 claim을 바꿔 잘못된 토큰을 만든다. */
public final class TestTokens {

    public static final String ISSUER = "http://localhost:8080";
    public static final String MCP_RESOURCE = ISSUER + "/mcp";
    public static final String CLIENT = "claude-code";
    public static final String WEB_CLIENT = "web";

    private final RSAKey key;
    private final JwtEncoder encoder;

    public TestTokens() {
        try {
            key = new RSAKeyGenerator(2048).keyID(UUID.randomUUID().toString()).algorithm(JWSAlgorithm.RS256).generate();
        } catch (JOSEException e) {
            throw new IllegalStateException(e);
        }
        encoder = new NimbusJwtEncoder(new ImmutableJWKSet<>(new JWKSet(key)));
    }

    public RSAKey key() {
        return key;
    }

    /** {@code /oauth2/jwks}의 응답. {@link StubServer}로 준다. */
    public String jwks() {
        return new JWKSet(key).toString();
    }

    public Jwt mcp(UUID member, UUID connection, UUID delegation, String scope, Consumer<Map<String, Object>> change) {
        return issue(TokenKind.MCP, member.toString(), CLIENT, MCP_RESOURCE, 300, scope, claims -> {
            claims.put(TokenClaims.CONNECTION_ID, connection.toString());
            claims.put(TokenClaims.DELEGATION_ID, delegation.toString());
            change.accept(claims);
        });
    }

    public Jwt internal(
            UUID member, UUID connection, UUID delegation, String scope, Consumer<Map<String, Object>> change) {
        return issue(TokenKind.INTERNAL, member.toString(), ServiceClients.MCP, Audiences.MEMBER_API, 60, scope,
                claims -> {
                    claims.put(TokenClaims.ORIGIN_CLIENT_ID, CLIENT);
                    claims.put(TokenClaims.CONNECTION_ID, connection.toString());
                    claims.put(TokenClaims.DELEGATION_ID, delegation.toString());
                    claims.put(TokenClaims.ACT, Map.of("sub", ServiceClients.MCP));
                    change.accept(claims);
                });
    }

    public Jwt web(UUID member, String scope, Consumer<Map<String, Object>> change) {
        return issue(TokenKind.WEB, member.toString(), WEB_CLIENT, Audiences.MEMBER_API, 300, scope, change);
    }

    public Jwt service(String client, String scope, Consumer<Map<String, Object>> change) {
        return issue(TokenKind.SERVICE, client, client, Audiences.AUTH_SERVER, 300, scope, change);
    }

    private Jwt issue(TokenKind kind, String subject, String client, String audience, long seconds, String scope,
            Consumer<Map<String, Object>> change) {
        var now = Instant.now();
        var claims = JwtClaimsSet.builder()
                .issuer(ISSUER).subject(subject).audience(List.of(audience))
                .id(UUID.randomUUID().toString()).issuedAt(now).expiresAt(now.plusSeconds(seconds))
                .claim(TokenClaims.PRINCIPAL_TYPE, kind.principalType().claim())
                .claim(TokenClaims.CLIENT_ID, client)
                .claim(TokenClaims.SCOPE, scope)
                .claims(change)
                .build();
        var header = JwsHeader.with(SignatureAlgorithm.RS256).keyId(key.getKeyID()).build();
        return encoder.encode(JwtEncoderParameters.from(header, claims));
    }
}
