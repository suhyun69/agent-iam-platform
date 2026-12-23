package io.agentiam.mcp.client;

import java.nio.file.Path;
import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.util.StringUtils;

/**
 * {@code application.yml}의 {@code agent-iam}. JWT의 시계 오차는 {@code TokenKind.CLOCK_SKEW}에 고정되어 있다.
 *
 * @param mcpResource 밖에 공개한 MCP 주소이자 받는 토큰의 audience
 * @param memberResource 토큰을 교환할 때 요청하는 대상
 * @param authUrl Auth의 내부 주소. 응답과 로그에 남기지 않는다
 * @param memberUrl Member API의 내부 주소. 응답과 로그에 남기지 않는다
 */
@ConfigurationProperties("agent-iam")
public record McpProperties(
        String issuer, String mcpResource, String memberResource, String jwkSetUri, String authUrl, String memberUrl,
        Duration connectTimeout, Duration readTimeout, ServiceClient serviceClient) {

    /** secret(개발)과 PKCS#8 PEM 형식의 RSA 개인 키(운영) 중 정확히 하나를 쓴다(A4). */
    public record ServiceClient(String id, String secret, String privateKeyFile) {

        public ServiceClient {
            if (StringUtils.hasText(secret) == StringUtils.hasText(privateKeyFile)) {
                throw new IllegalArgumentException(
                        "agent-iam.service-client의 secret과 private-key-file 중 하나만 있어야 한다");
            }
        }

        boolean usesPrivateKey() {
            return StringUtils.hasText(privateKeyFile);
        }

        Path privateKeyPath() {
            return Path.of(privateKeyFile);
        }

        @Override
        public String toString() {
            return "ServiceClient[id=" + id + "]";
        }
    }
}
