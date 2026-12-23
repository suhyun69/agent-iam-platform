package io.agentiam.member.config;

import java.nio.file.Path;
import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.util.StringUtils;

/** {@code application.yml}의 {@code agent-iam}. JWT의 시계 오차는 {@code TokenKind.CLOCK_SKEW}에 고정되어 있다. */
@ConfigurationProperties("agent-iam")
public record MemberProperties(
        String issuer, String memberResource, String jwkSetUri, Policy policy, ServiceClient serviceClient) {

    /**
     * @param url Auth의 내부 주소. 서비스 토큰도 여기서 받는다
     * @param maxAgeAtCommit 인가를 요청한 뒤 변경을 커밋할 수 있는 시간(R18)
     */
    public record Policy(String url, Duration connectTimeout, Duration readTimeout, Duration maxAgeAtCommit) {
    }

    /** secret(개발)과 PKCS#8 PEM 형식의 RSA 개인 키(운영) 중 정확히 하나를 쓴다(A4). */
    public record ServiceClient(String id, String secret, String privateKeyFile) {

        public ServiceClient {
            if (StringUtils.hasText(secret) == StringUtils.hasText(privateKeyFile)) {
                throw new IllegalArgumentException(
                        "agent-iam.service-client의 secret과 private-key-file 중 하나만 있어야 한다");
            }
        }

        public boolean usesPrivateKey() {
            return StringUtils.hasText(privateKeyFile);
        }

        public Path privateKeyPath() {
            return Path.of(privateKeyFile);
        }

        @Override
        public String toString() {
            return "ServiceClient[id=" + id + "]";
        }
    }
}
