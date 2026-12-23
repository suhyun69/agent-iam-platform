package io.agentiam.auth.exchange;

import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import io.agentiam.auth.contract.AuthAudit;
import io.agentiam.auth.contract.TokenGrantExtension;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.web.authentication.AuthenticationConverter;
import org.springframework.stereotype.Component;

@Component
class TokenExchangeExtension implements TokenGrantExtension {

    private final TokenExchangeConverter converter = new TokenExchangeConverter();
    private final TokenExchangeProvider provider;

    TokenExchangeExtension(InternalTokenIssuer tokens, AuthAudit audit, JWKSource<SecurityContext> keys,
            @Value("${agent-iam.issuer}") String issuer, @Value("${agent-iam.mcp-resource}") String mcpResource) {
        this.provider = new TokenExchangeProvider(tokens, audit, keys, issuer, mcpResource);
    }

    @Override
    public AuthorizationGrantType grantType() {
        return AuthorizationGrantType.TOKEN_EXCHANGE;
    }

    @Override
    public AuthenticationConverter converter() {
        return converter;
    }

    @Override
    public AuthenticationProvider provider() {
        return provider;
    }
}
