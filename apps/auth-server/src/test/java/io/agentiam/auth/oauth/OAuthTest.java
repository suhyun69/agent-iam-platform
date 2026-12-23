package io.agentiam.auth.oauth;

import io.agentiam.test.TestDatabase;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.ActiveProfiles;

/** OAuth를 HTTP로 확인하는 테스트. 모두 같은 설정이라 앱 하나를 함께 쓴다. */
@Target(ElementType.TYPE)
@Retention(RetentionPolicy.RUNTIME)
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("local")
@Import({TestDatabase.Iam.class, OAuthDriver.class})
@interface OAuthTest {
}
