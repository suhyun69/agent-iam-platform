package io.agentiam.gateway.route;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/** 뒷단의 서버가 죽어 연결 요청에 아무 답도 없을 때. 거절되는 것과 달리 제한 시간까지 기다린다. */
class UnreachableUpstreamTest extends GatewayFixture {

    private static final List<Socket> WAITING = new ArrayList<>();
    private static final ServerSocket SILENT = silent();

    @DynamicPropertySource
    static void silentMcp(DynamicPropertyRegistry registry) {
        registry.add("test.mcp-url", () -> "http://127.0.0.1:" + SILENT.getLocalPort());
    }

    @AfterAll
    static void close() throws IOException {
        for (var socket : WAITING) {
            socket.close();
        }
        SILENT.close();
    }

    @Test
    void failsSoonInsteadOfWaitingForTheConnection() {
        var response = assertTimeoutPreemptively(Duration.ofSeconds(5),
                () -> send("GET", "/.well-known/oauth-protected-resource/mcp"));

        assertThat(response.statusCode()).isEqualTo(500);
        assertThat(response.body()).contains("\"code\":\"INTERNAL_ERROR\"").doesNotContain("127.0.0.1");
    }

    /** 받아 주지 않는 연결로 대기열을 채운다. 그 뒤의 연결 요청에는 답이 없다. */
    private static ServerSocket silent() {
        try {
            var server = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"));
            for (var i = 0; i < 1000; i++) {
                var socket = new Socket();
                WAITING.add(socket);
                try {
                    socket.connect(new InetSocketAddress("127.0.0.1", server.getLocalPort()), 300);
                } catch (SocketTimeoutException e) {
                    return server;
                }
            }
            throw new IllegalStateException("대기열이 차지 않는다");
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }
}
