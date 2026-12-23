package io.agentiam.auth.oauth;

import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;

/** {@code application.yml}의 {@code agent-iam} 가운데 토큰 발급이 쓰는 값. */
@ConfigurationProperties("agent-iam")
record OAuthProperties(String issuer, String mcpResource, String memberResource, Duration clockSkew, Ttl ttl,
        SigningKey signingKey, Clients clients) {

    record Ttl(Duration mcpToken, Duration delegation, Duration webToken, Duration serviceToken,
            Duration authorizationCode) {
    }

    /** @param generate 파일이 없을 때 새로 만든다. 로컬에서만 켠다 */
    record SigningKey(String file, boolean generate) {
    }

    record Clients(PublicClient claudeCode, PublicClient web, ServiceClient svcMcp, ServiceClient svcMember) {
    }

    record PublicClient(List<String> redirectUris) {

        PublicClient {
            redirectUris = redirectUris == null ? List.of()
                    : redirectUris.stream().map(String::strip).filter(uri -> !uri.isEmpty()).toList();
        }
    }

    /** secret과 공개 키 파일 중 하나만 쓴다. */
    record ServiceClient(String secret, String jwkSetFile) {

        boolean usesSecret() {
            return hasText(secret);
        }

        Path keys() {
            return Path.of(jwkSetFile);
        }

        boolean hasOneCredential() {
            return usesSecret() != hasText(jwkSetFile);
        }

        /** 오류 메시지와 로그에 secret이 나오지 않게 한다. */
        @Override
        public String toString() {
            return "ServiceClient[jwkSetFile=" + jwkSetFile + "]";
        }
    }

    static boolean hasText(String value) {
        return value != null && !value.isBlank();
    }
}
