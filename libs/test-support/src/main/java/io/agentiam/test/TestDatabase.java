package io.agentiam.test;

import java.nio.file.Files;
import java.nio.file.Path;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.test.context.DynamicPropertyRegistrar;
import org.testcontainers.postgresql.PostgreSQLContainer;
import org.testcontainers.utility.MountableFile;

/**
 * 운영과 같은 schema와 role을 가진 PostgreSQL. 테스트 JVM마다 하나를 띄워 함께 쓴다.
 * 데이터를 지우지 않으므로 테스트마다 새 ID를 만들어 쓴다.
 *
 * <p>{@code @Import(TestDatabase.Iam.class)}처럼 붙인다.
 */
public final class TestDatabase {

    private static final String PASSWORD = "test-only";

    private TestDatabase() {
    }

    /** {@code iam} role로 접속한다. */
    @TestConfiguration(proxyBeanMethods = false)
    public static class Iam {

        @Bean
        DynamicPropertyRegistrar iamDatabase() {
            return connectAs("iam");
        }
    }

    /** {@code member} role로 접속한다. */
    @TestConfiguration(proxyBeanMethods = false)
    public static class Member {

        @Bean
        DynamicPropertyRegistrar memberDatabase() {
            return connectAs("member");
        }
    }

    private static DynamicPropertyRegistrar connectAs(String role) {
        return registry -> {
            registry.add("spring.datasource.url", Holder.POSTGRES::getJdbcUrl);
            registry.add("spring.datasource.username", () -> role);
            registry.add("spring.datasource.password", () -> PASSWORD);
        };
    }

    private static final class Holder {

        static final PostgreSQLContainer POSTGRES = start();

        private static PostgreSQLContainer start() {
            var container = new PostgreSQLContainer("postgres:17-alpine")
                    .withEnv("IAM_DB_PASSWORD", PASSWORD)
                    .withEnv("MEMBER_DB_PASSWORD", PASSWORD)
                    .withCopyFileToContainer(
                            MountableFile.forHostPath(repositoryRoot().resolve("infra/postgres/01-schemas.sh"), 0755),
                            "/docker-entrypoint-initdb.d/01-schemas.sh");
            container.start();
            return container;
        }
    }

    /** 저장소의 최상위 폴더. 계약 파일을 읽을 때도 쓴다. */
    public static Path repositoryRoot() {
        var dir = Path.of("").toAbsolutePath();
        while (dir != null && !Files.exists(dir.resolve("settings.gradle.kts"))) {
            dir = dir.getParent();
        }
        if (dir == null) {
            throw new IllegalStateException("저장소 안에서 실행해야 한다");
        }
        return dir;
    }
}
