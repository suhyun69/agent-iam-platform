package io.agentiam.auth.oauth;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.RSAPublicKeySpec;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.converter.RsaKeyConverters;

/** 모든 토큰을 서명하는 RSA 키. 다른 작업은 이 bean만 받아 쓴다. */
@Configuration(proxyBeanMethods = false)
class SigningKeyConfiguration {

    private static final Logger log = LoggerFactory.getLogger(SigningKeyConfiguration.class);
    private static final int MIN_BITS = 2048;

    @Bean
    JWKSource<SecurityContext> signingKeys(OAuthProperties properties) {
        return new ImmutableJWKSet<>(new JWKSet(signingKey(properties.signingKey())));
    }

    static RSAKey signingKey(OAuthProperties.SigningKey settings) {
        if (OAuthProperties.hasText(settings.file())) {
            return withThumbprint(read(Path.of(settings.file())));
        }
        if (!settings.generate()) {
            throw new IllegalStateException("서명 키 파일이 없다. SIGNING_KEY_FILE을 설정한다");
        }
        log.warn("서명 키를 새로 만들었다. 다시 띄우면 지금 발급한 토큰은 모두 무효가 된다");
        return withThumbprint(generate());
    }

    private static RSAPrivateCrtKey read(Path file) {
        try (var pem = Files.newInputStream(file)) {
            if (RsaKeyConverters.pkcs8().convert(pem) instanceof RSAPrivateCrtKey key
                    && key.getModulus().bitLength() >= MIN_BITS) {
                return key;
            }
            throw new IllegalStateException("서명 키는 " + MIN_BITS + "비트 이상의 RSA 개인 키여야 한다: " + file);
        } catch (IOException | IllegalArgumentException e) {
            throw new IllegalStateException("서명 키를 읽을 수 없다. PKCS#8 PEM 형식이어야 한다: " + file, e);
        }
    }

    private static RSAPrivateCrtKey generate() {
        try {
            var generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(MIN_BITS);
            return (RSAPrivateCrtKey) generator.generateKeyPair().getPrivate();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** key ID를 키에서 계산한다. 키가 바뀌면 ID도 바뀌므로, 받는 쪽이 옛 공개 키를 다시 쓰지 않는다. */
    private static RSAKey withThumbprint(RSAPrivateCrtKey key) {
        try {
            var publicKey = (RSAPublicKey) KeyFactory.getInstance("RSA")
                    .generatePublic(new RSAPublicKeySpec(key.getModulus(), key.getPublicExponent()));
            return new RSAKey.Builder(publicKey).privateKey(key)
                    .keyUse(KeyUse.SIGNATURE).algorithm(JWSAlgorithm.RS256).keyIDFromThumbprint().build();
        } catch (GeneralSecurityException | JOSEException e) {
            throw new IllegalStateException(e);
        }
    }
}
