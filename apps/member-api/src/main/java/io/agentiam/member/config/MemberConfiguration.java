package io.agentiam.member.config;

import java.time.Clock;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.jackson.autoconfigure.JsonMapperBuilderCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import tools.jackson.databind.DeserializationFeature;

@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(MemberProperties.class)
class MemberConfiguration {

    @Bean
    Clock clock() {
        return Clock.systemUTC();
    }

    /** 계약의 {@code additionalProperties: false}. {@code memberId}처럼 받지 않는 값을 조용히 무시하지 않는다. */
    @Bean
    JsonMapperBuilderCustomizer rejectUnknownFields() {
        return builder -> builder.enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES);
    }
}
