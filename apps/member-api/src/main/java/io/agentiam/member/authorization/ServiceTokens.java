package io.agentiam.member.authorization;

import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.RSAKey;
import io.agentiam.member.config.MemberProperties;
import io.agentiam.security.Scopes;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.RSAPublicKeySpec;
import java.util.List;
import org.springframework.http.converter.FormHttpMessageConverter;
import org.springframework.security.converter.RsaKeyConverters;
import org.springframework.security.oauth2.client.AuthorizedClientServiceOAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.ClientCredentialsOAuth2AuthorizedClientProvider;
import org.springframework.security.oauth2.client.InMemoryOAuth2AuthorizedClientService;
import org.springframework.security.oauth2.client.OAuth2AuthorizeRequest;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientService;
import org.springframework.security.oauth2.client.endpoint.NimbusJwtClientAuthenticationParametersConverter;
import org.springframework.security.oauth2.client.endpoint.OAuth2ClientCredentialsGrantRequest;
import org.springframework.security.oauth2.client.endpoint.RestClientClientCredentialsTokenResponseClient;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.http.converter.OAuth2AccessTokenResponseHttpMessageConverter;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;

/**
 * {@code svc-member} 자신의 토큰. 회원의 신원이나 인가 결정이 아니므로 만료 직전까지 다시 쓴다.
 * 개발은 secret, 운영은 {@code private_key_jwt}로 받는다(A4).
 */
@Component
class ServiceTokens {

    private static final String REGISTRATION = "auth-server";

    private final AuthorizedClientServiceOAuth2AuthorizedClientManager manager;
    private final OAuth2AuthorizedClientService saved;
    private final String principal;

    ServiceTokens(MemberProperties properties, AuthHttp auth) {
        var client = properties.serviceClient();
        principal = client.id();
        var registration = ClientRegistration.withRegistrationId(REGISTRATION)
                .clientId(client.id())
                .clientSecret(client.secret())
                .clientAuthenticationMethod(client.usesPrivateKey()
                        ? ClientAuthenticationMethod.PRIVATE_KEY_JWT : ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
                .tokenUri(properties.policy().url() + "/oauth2/token")
                .scope(Scopes.POLICY_CHECK)
                .build();

        var tokenClient = new RestClientClientCredentialsTokenResponseClient();
        tokenClient.setRestClient(RestClient.builder()
                .requestFactory(auth.requestFactory())
                .configureMessageConverters(converters -> converters
                        .addCustomConverter(new FormHttpMessageConverter())
                        .addCustomConverter(new OAuth2AccessTokenResponseHttpMessageConverter()))
                .build());
        if (client.usesPrivateKey()) {
            var key = readKey(client.privateKeyPath());
            var assertion = new NimbusJwtClientAuthenticationParametersConverter<OAuth2ClientCredentialsGrantRequest>(
                    ignored -> key);
            // 부르는 주소는 내부 주소라서 Auth가 아는 자기 이름과 다르다. 언제나 같은 issuer를 쓴다.
            assertion.setJwtClientAssertionCustomizer(
                    context -> context.getClaims().audience(List.of(properties.issuer())));
            tokenClient.addParametersConverter(assertion);
        }
        var provider = new ClientCredentialsOAuth2AuthorizedClientProvider();
        provider.setAccessTokenResponseClient(tokenClient);

        var registrations = new InMemoryClientRegistrationRepository(registration);
        saved = new InMemoryOAuth2AuthorizedClientService(registrations);
        manager = new AuthorizedClientServiceOAuth2AuthorizedClientManager(registrations, saved);
        manager.setAuthorizedClientProvider(provider);
    }

    String get() {
        var client = manager.authorize(
                OAuth2AuthorizeRequest.withClientRegistrationId(REGISTRATION).principal(principal).build());
        if (client == null) {
            throw new IllegalStateException("서비스 토큰을 받지 못했다");
        }
        return client.getAccessToken().getTokenValue();
    }

    void discard() {
        saved.removeAuthorizedClient(REGISTRATION, principal);
    }

    private static JWK readKey(Path file) {
        try (var pem = Files.newInputStream(file)) {
            if (!(RsaKeyConverters.pkcs8().convert(pem) instanceof RSAPrivateCrtKey key)) {
                throw new IllegalArgumentException("RSA 개인 키가 아니다: " + file);
            }
            var publicKey = (RSAPublicKey) KeyFactory.getInstance("RSA")
                    .generatePublic(new RSAPublicKeySpec(key.getModulus(), key.getPublicExponent()));
            return new RSAKey.Builder(publicKey).privateKey(key).build();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        } catch (GeneralSecurityException e) {
            throw new IllegalArgumentException("읽을 수 없는 개인 키: " + file, e);
        }
    }
}
