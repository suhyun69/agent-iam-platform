# syntax=docker/dockerfile:1
# 빌드 문맥은 저장소 루트다: docker build -f apps/auth-server/Dockerfile .
FROM eclipse-temurin:21-jdk@sha256:a23dfdaf46f0fed2a5332565fe504fc02cfe0149ca68f6a58722ab96020cf68d AS build
WORKDIR /src
COPY . .
# 네 앱의 빌드 단계를 똑같이 두면 BuildKit이 한 번만 실행한다. 앱마다 다르게 쓰지 않는다.
RUN --mount=type=cache,target=/root/.gradle,sharing=locked ./gradlew --no-daemon bootJar

FROM eclipse-temurin:21-jre-alpine@sha256:5d7689f47d670aca766b9503a70bccc2d73b4eb9221ae8f714ae958313c4ce70
RUN adduser -D -H -u 10001 app
COPY --from=build /src/apps/auth-server/build/libs/app.jar /app/app.jar
USER app
ENTRYPOINT ["java", "-XX:MaxRAMPercentage=75", "-jar", "/app/app.jar"]
