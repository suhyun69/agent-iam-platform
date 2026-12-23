package io.agentiam.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.net.CookieManager;
import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpRequest.BodyPublishers;
import java.net.http.HttpResponse;
import java.net.http.HttpResponse.BodyHandlers;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import org.springframework.web.util.HtmlUtils;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** gateway(8080)만 부르는 HTTP client. cookie를 지키고 redirect를 따라가지 않는다. */
final class Browser {

    static final String GATEWAY = "http://localhost:8080";
    static final JsonMapper JSON = new JsonMapper();

    record Reply(int status, String location, String challenge, String body) {

        JsonNode json() {
            return JSON.readTree(body);
        }

        /** 화면의 숨은 값. */
        String hidden(String name) {
            var input = Pattern.compile("name=\"" + name + "\"[^>]*value=\"([^\"]*)\"").matcher(body);
            assertThat(input.find()).as("%s가 화면에 없다(%s)", name, status).isTrue();
            return HtmlUtils.htmlUnescape(input.group(1));
        }

        /** 이동할 주소의 query 값. 없으면 null이다. */
        String query(String name) {
            assertThat(location).as("이동하지 않았다: %s %s", status, body).isNotNull();
            var value = Pattern.compile("[?&]" + name + "=([^&]*)").matcher(location);
            return value.find() ? URLDecoder.decode(value.group(1), StandardCharsets.UTF_8) : null;
        }
    }

    private final HttpClient http = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1)
            .cookieHandler(new CookieManager()).connectTimeout(Duration.ofSeconds(5)).build();

    Reply get(String path, String... headers) {
        return send(request(path, headers).GET());
    }

    Reply post(String path, Map<String, ?> form, String... headers) {
        return send(request(path, headers).header("Content-Type", "application/x-www-form-urlencoded")
                .POST(BodyPublishers.ofString(encode(form))));
    }

    Reply json(String method, String path, Object body, String... headers) {
        return send(request(path, headers).header("Content-Type", "application/json")
                .method(method, BodyPublishers.ofString(JSON.writeValueAsString(body))));
    }

    static String encode(Map<String, ?> form) {
        return form.entrySet().stream().flatMap(each -> (each.getValue() instanceof List<?> many ? many
                        : List.of(each.getValue())).stream().map(value -> each.getKey() + "="
                                + URLEncoder.encode(value.toString(), StandardCharsets.UTF_8)))
                .collect(Collectors.joining("&"));
    }

    private static HttpRequest.Builder request(String path, String... headers) {
        var request = HttpRequest.newBuilder(URI.create(path.startsWith("http") ? path : GATEWAY + path))
                .timeout(Duration.ofSeconds(30));
        return headers.length == 0 ? request : request.headers(headers);
    }

    /** 로그인하지 않은 요청은 모두 한 주소로 세므로 테스트가 한도에 닿을 수 있다. 그때는 다음 1분을 기다린다. */
    private Reply send(HttpRequest.Builder builder) {
        try {
            HttpResponse<String> response;
            while ((response = http.send(builder.build(), BodyHandlers.ofString())).statusCode() == 429) {
                Thread.sleep(3000);
            }
            var headers = response.headers();
            return new Reply(response.statusCode(), headers.firstValue("Location").orElse(null),
                    headers.firstValue("WWW-Authenticate").orElse(null), response.body());
        } catch (IOException e) {
            return new Reply(0, null, null, e.toString());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
    }
}
