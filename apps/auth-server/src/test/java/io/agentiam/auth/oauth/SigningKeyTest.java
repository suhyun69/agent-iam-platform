package io.agentiam.auth.oauth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.agentiam.auth.oauth.OAuthProperties.SigningKey;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPairGenerator;
import java.util.Base64;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class SigningKeyTest {

    @TempDir
    Path dir;

    private SigningKey pem(String algorithm, int bits) throws Exception {
        var generator = KeyPairGenerator.getInstance(algorithm);
        generator.initialize(bits);
        return file("-----BEGIN PRIVATE KEY-----\n"
                + Base64.getMimeEncoder().encodeToString(generator.generateKeyPair().getPrivate().getEncoded())
                + "\n-----END PRIVATE KEY-----\n");
    }

    private SigningKey file(String content) throws IOException {
        return new SigningKey(Files.writeString(Files.createTempFile(dir, "key", ".pem"), content).toString(), false);
    }

    @Test
    void 같은_파일은_같은_key_ID고_키가_바뀌면_ID도_바뀐다() throws Exception {
        var settings = pem("RSA", 2048);
        var key = SigningKeyConfiguration.signingKey(settings);

        assertThat(SigningKeyConfiguration.signingKey(settings)).isEqualTo(key);
        assertThat(SigningKeyConfiguration.signingKey(pem("RSA", 2048)).getKeyID()).isNotEqualTo(key.getKeyID());
        assertThat(key.isPrivate()).isTrue();
    }

    @Test
    void 파일이_없으면_로컬에서만_새로_만든다() {
        assertThat(SigningKeyConfiguration.signingKey(new SigningKey("", true)).isPrivate()).isTrue();
        assertThatThrownBy(() -> SigningKeyConfiguration.signingKey(new SigningKey("", false)))
                .hasMessageContaining("SIGNING_KEY_FILE");
        // 경로를 잘못 적었을 때 조용히 새 키로 뜨지 않는다.
        assertThatThrownBy(() -> SigningKeyConfiguration.signingKey(new SigningKey(dir + "/missing", true)))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    void 약하거나_형식이_다른_키로는_뜨지_않는다() throws Exception {
        for (var settings : new SigningKey[] {pem("RSA", 1024), pem("EC", 256), file("not a key")}) {
            assertThatThrownBy(() -> SigningKeyConfiguration.signingKey(settings))
                    .isInstanceOf(IllegalStateException.class);
        }
    }
}
