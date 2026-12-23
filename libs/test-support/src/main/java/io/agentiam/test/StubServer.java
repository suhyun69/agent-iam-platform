package io.agentiam.test;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Function;

/** 다른 서비스를 흉내 내는 서버. 느린 응답과 끊긴 연결도 만든다. 테스트 도중 {@link #answer}로 행동을 바꾼다. */
public final class StubServer implements AutoCloseable {

    public record Request(String method, String path, Map<String, List<String>> headers, String body) {

        /** 헤더의 첫 값. 없으면 null이다. */
        public String header(String name) {
            return headers.entrySet().stream().filter(e -> e.getKey().equalsIgnoreCase(name))
                    .map(e -> e.getValue().getFirst()).findFirst().orElse(null);
        }
    }

    /** @param delay 요청을 처리한 뒤 답하기까지 기다리는 시간 */
    public record Response(int status, String contentType, String body, Duration delay, boolean dropped) {

        public static Response json(int status, String body) {
            return new Response(status, "application/json", body, Duration.ZERO, false);
        }

        /** 응답하지 않고 연결을 끊는다. 요청은 받았으므로 상대는 처리 여부를 모른다. */
        public static Response drop() {
            return new Response(0, null, "", Duration.ZERO, true);
        }

        public Response after(Duration delay) {
            return new Response(status, contentType, body, delay, dropped);
        }
    }

    private final HttpServer server;
    private final ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor();
    private final List<Request> requests = new CopyOnWriteArrayList<>();
    private volatile Function<Request, Response> answer;

    public StubServer(Function<Request, Response> answer) {
        this.answer = answer;
        try {
            server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        server.setExecutor(executor);
        server.createContext("/", this::handle);
        server.start();
    }

    public void answer(Function<Request, Response> answer) {
        this.answer = answer;
    }

    public String url() {
        return "http://localhost:" + server.getAddress().getPort();
    }

    /** 지금까지 받은 요청. */
    public List<Request> requests() {
        return List.copyOf(requests);
    }

    private void handle(HttpExchange exchange) throws IOException {
        try (exchange) {
            var request = new Request(exchange.getRequestMethod(), exchange.getRequestURI().toString(),
                    Map.copyOf(exchange.getRequestHeaders()),
                    new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            requests.add(request);
            var response = answer.apply(request);
            Thread.sleep(response.delay());
            if (response.dropped()) {
                return;
            }
            var body = response.body().getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", response.contentType());
            exchange.sendResponseHeaders(response.status(), body.length == 0 ? -1 : body.length);
            exchange.getResponseBody().write(body);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    @Override
    public void close() {
        server.stop(0);
        executor.shutdownNow();
    }
}
