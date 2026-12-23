package io.agentiam.observability;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class SecretMaskerTest {

    @ParameterizedTest
    @ValueSource(strings = {
        "got eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJTRUNSRVQifQ.c2lnLVNFQ1JFVA from client",
        "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJTRUNSRVQifQ",
        "Authorization: Bearer SECRET-opaque.value~1",
        "authorization=[Basic U0VDUkVUOlNFQ1JFVA==]",
        "grant_type=refresh_token&refresh_token=SECRET&client_id=claude-code",
        "GET /callback?code=SECRET&state=x",
        "code=SECRET-0123456789012345678901234567890123456789",
        "code_verifier=SECRET",
        "client_assertion=SECRET",
        "{\"password\":\"SECRET\"}",
        "{\"password\" : \"SEC\\\"RET\"}",
        "{\"password\":\"my SECRET phrase\",\"email\":\"a@b.c\"}",
        "{\"message\":\"body={\\\"newPassword\\\":\\\"SECRET\\\"}\"}",
        "{\"message\":\"body={\\\"password\\\":\\\"a\\\\\\\"SECRET\\\"}\"}",
        "SignupRequest[email=a@b.c, password=my SECRET phrase]",
        "SignupRequest[password='SECRET', email=a@b.c]",
        "Cookie: JSESSIONID=SECRET",
        "clientSecret: SECRET",
    })
    void secretsAreMasked(String line) {
        assertThat(SecretMasker.mask(line)).contains("***").doesNotContain("SECRET", "U0VDUkVU", "U0VDUkVUOl", "c2ln", "eyJ");
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "delegation 7f1c ended: reason_code=MEMBER_REVOKED",
        "status code: 404",
        "ApiError[status=503, code=COMMIT_DEADLINE_EXCEEDED]",
        "token exchange rejected for client svc-mcp",
        "grant_type=refresh_token&client_id=claude-code",
        "{\"message\":\"started\",\"traceId\":\"4bf92f3577b34da6a3ce929d0e0e4736\"}",
    })
    void ordinaryLinesAreKept(String line) {
        assertThat(SecretMasker.mask(line)).isEqualTo(line);
    }

    @Test
    void surroundingFieldsSurvive() {
        assertThat(SecretMasker.mask("{\"password\":\"x y\",\"email\":\"a@b.c\"}"))
                .isEqualTo("{\"password\":\"***\",\"email\":\"a@b.c\"}");
        assertThat(SecretMasker.mask("refresh_token=abc&client_id=web")).isEqualTo("refresh_token=***&client_id=web");
    }

    @Test
    void longLinesAreFast() {
        var inputs = new String[] {"token".repeat(40_000), "eyJ".repeat(60_000), "password=\"" + "\\".repeat(200_000),
            "a".repeat(200_000), "password" + " ".repeat(100_000), "Bearer ".repeat(30_000)};
        for (var input : inputs) {
            Assertions.assertTimeoutPreemptively(Duration.ofSeconds(2), () -> SecretMasker.mask(input));
        }
    }
}
