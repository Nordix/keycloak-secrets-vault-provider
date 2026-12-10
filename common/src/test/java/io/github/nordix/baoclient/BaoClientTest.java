/**
 * Copyright (c) 2026 OpenInfra Foundation Europe and others.
 *
 * All rights reserved. This program and the accompanying materials
 * are made available under the terms of the Apache License, Version 2.0
 * which accompanies this distribution, and is available at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
package io.github.nordix.baoclient;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.api.io.TempDir;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;

import io.github.nordix.baoclient.RestClient.RestClientException;

class BaoClientTest {

    @TempDir
    Path tempDir;

    /**
     * Test connection refused.
     * Uses a free port that is not listening, causing ConnectException.
     */
    @Test
    void testConnectionRefused() throws Exception {
        Path tokenFile = tempDir.resolve("token");
        Files.writeString(tokenFile, "dummy-jwt-token");

        // Find a free port, then close it so nothing is listening on it.
        int port;
        try (ServerSocket s = new ServerSocket(0)) {
            port = s.getLocalPort();
        }

        BaoClient client = new BaoClient(URI.create("http://127.0.0.1:" + port));

        long start = System.currentTimeMillis();
        RestClientException ex = Assertions.assertThrows(
                RestClientException.class,
                () -> client.loginWithKubernetes(tokenFile.toString(), "test-role"));
        long elapsed = System.currentTimeMillis() - start;

        Assertions.assertEquals(
                "Failed to send POST to http://127.0.0.1:" + port + "/v1/auth/kubernetes/login: java.net.ConnectException",
                ex.getMessage());
        Assertions.assertTrue(elapsed < 1000, "Expected connection refused immediately but took " + elapsed + "ms");
    }

    /**
     * Test connect timeout.
     * Uses a non-routable IP address so that SYN packets are silently dropped,
     * causing HttpConnectTimeoutException after the default connect timeout.
     */
    @Test
    void testConnectTimeout() throws Exception {
        Path tokenFile = tempDir.resolve("token");
        Files.writeString(tokenFile, "dummy-jwt-token");

        BaoClient client = new BaoClient(URI.create("http://192.0.2.1:8200"));

        long start = System.currentTimeMillis();
        RestClientException ex = Assertions.assertThrows(
                RestClientException.class,
                () -> client.loginWithKubernetes(tokenFile.toString(), "test-role"));
        long elapsed = System.currentTimeMillis() - start;

        Assertions.assertEquals(
                "Failed to send POST to http://192.0.2.1:8200/v1/auth/kubernetes/login: java.net.http.HttpConnectTimeoutException: HTTP connect timed out",
                ex.getMessage());
        Assertions.assertTrue(elapsed >= 3000 && elapsed < 6000,
                "Expected connect timeout after ~3s but took " + elapsed + "ms");
    }

    /**
     * Test request timeout.
     * Uses a server that accepts TCP connections but never responds,
     * causing HttpTimeoutException after REQUEST_TIMEOUT.
     */
    @Test
    void testRequestTimeout() throws Exception {
        Path tokenFile = tempDir.resolve("token");
        Files.writeString(tokenFile, "dummy-jwt-token");

        try (ServerSocket server = new ServerSocket(0)) {
            Thread acceptor = new Thread(() -> {
                while (!server.isClosed()) {
                    try {
                        server.accept(); // Accept but never write anything.
                    } catch (IOException ignored) {
                        // Expected once the server socket is closed at the end of the test.
                    }
                }
            });
            acceptor.setDaemon(true);
            acceptor.start();

            BaoClient client = new BaoClient(
                    URI.create("http://127.0.0.1:" + server.getLocalPort()));

            long start = System.currentTimeMillis();
            RestClientException ex = Assertions.assertThrows(
                    RestClientException.class,
                    () -> client.loginWithKubernetes(tokenFile.toString(), "test-role"));
            long elapsed = System.currentTimeMillis() - start;

            Assertions.assertEquals(
                    "Failed to send POST to http://127.0.0.1:" + server.getLocalPort() + "/v1/auth/kubernetes/login: java.net.http.HttpTimeoutException: request timed out",
                    ex.getMessage());
            Assertions.assertTrue(elapsed >= 10000 && elapsed < 13000,
                    "Expected request timeout after ~10s but took " + elapsed + "ms");
        }
    }

    /**
     * The connect timeout is configurable and the configured value takes effect.
     * Shortens it to 1s and asserts the failure arrives well before the 3s default.
     */
    @Test
    void testConnectTimeoutIsConfigurable() throws Exception {
        Path tokenFile = tempDir.resolve("token");
        Files.writeString(tokenFile, "dummy-jwt-token");

        BaoClient client = new BaoClient(URI.create("http://192.0.2.1:8200"))
                .withConnectTimeout(Duration.ofSeconds(1));

        long start = System.currentTimeMillis();
        RestClientException ex = Assertions.assertThrows(
                RestClientException.class,
                () -> client.loginWithKubernetes(tokenFile.toString(), "test-role"));
        long elapsed = System.currentTimeMillis() - start;

        Assertions.assertTrue(ex.getMessage().contains("HttpConnectTimeoutException"), ex.getMessage());
        Assertions.assertTrue(elapsed >= 1000 && elapsed < 3000,
                "Expected connect timeout after ~1s but took " + elapsed + "ms");
    }

    /**
     * The request timeout is configurable and the configured value takes effect.
     * Shortens it to 2s against a server that accepts the connection but never
     * responds, and asserts the failure arrives well before the 10s default.
     */
    @Test
    void testRequestTimeoutIsConfigurable() throws Exception {
        Path tokenFile = tempDir.resolve("token");
        Files.writeString(tokenFile, "dummy-jwt-token");

        try (ServerSocket server = new ServerSocket(0)) {
            Thread acceptor = new Thread(() -> {
                while (!server.isClosed()) {
                    try {
                        server.accept(); // Accept but never write anything.
                    } catch (IOException ignored) {
                        // Expected once the server socket is closed at the end of the test.
                    }
                }
            });
            acceptor.setDaemon(true);
            acceptor.start();

            BaoClient client = new BaoClient(URI.create("http://127.0.0.1:" + server.getLocalPort()))
                    .withRequestTimeout(Duration.ofSeconds(2));

            long start = System.currentTimeMillis();
            RestClientException ex = Assertions.assertThrows(
                    RestClientException.class,
                    () -> client.loginWithKubernetes(tokenFile.toString(), "test-role"));
            long elapsed = System.currentTimeMillis() - start;

            Assertions.assertTrue(ex.getMessage().contains("HttpTimeoutException"), ex.getMessage());
            Assertions.assertTrue(elapsed >= 2000 && elapsed < 5000,
                    "Expected request timeout after ~2s but took " + elapsed + "ms");
        }
    }

    /**
     * Test HTTP error status response (500).
     */
    @Test
    void testErrorStatusResponse() throws Exception {
        Path tokenFile = tempDir.resolve("token");
        Files.writeString(tokenFile, "dummy-jwt-token");

        String responseBody = "{\"errors\":[\"permission denied\"]}";
        String httpResponse = "HTTP/1.1 500 Internal Server Error\r\n"
                + "Content-Type: application/json\r\n"
                + "Content-Length: " + responseBody.length() + "\r\n"
                + "\r\n"
                + responseBody;

        try (ServerSocket server = new ServerSocket(0)) {
            Thread responder = new Thread(() -> {
                while (!server.isClosed()) {
                    try (Socket conn = server.accept()) {
                        conn.getInputStream().readNBytes(1);
                        OutputStream out = conn.getOutputStream();
                        out.write(httpResponse.getBytes(StandardCharsets.UTF_8));
                        out.flush();
                    } catch (IOException ignored) {
                        // Expected once the server socket is closed at the end of the test.
                    }
                }
            });
            responder.setDaemon(true);
            responder.start();

            BaoClient client = new BaoClient(URI.create("http://127.0.0.1:" + server.getLocalPort()));

            long start = System.currentTimeMillis();
            BaoClient.BaoClientException ex = Assertions.assertThrows(
                    BaoClient.BaoClientException.class,
                    () -> client.loginWithKubernetes(tokenFile.toString(), "test-role"));
            long elapsed = System.currentTimeMillis() - start;

            Assertions.assertEquals(500, ex.getStatusCode());
            Assertions.assertEquals(
                    "Failed to log in to http://127.0.0.1:" + server.getLocalPort() + ". HTTP response code 500 body: " + responseBody,
                    ex.getMessage());
            Assertions.assertTrue(elapsed < 1000, "Expected error response immediately but took " + elapsed + "ms");
        }
    }

    @Test
    void pathsThatLeaveTheMountAreRejectedWithoutRequest() throws Exception {
        try (StubServer stub = new StubServer(200, "{\"data\":{\"secret\":\"v\"}}")) {
            BaoClient client = stub.client();
            List<Executable> calls = List.of(
                    () -> client.kv1Get("secret", "keycloak/../x"),
                    () -> client.kv1Get("secret", "keycloak/./x"),
                    () -> client.kv1Get("secret", "keycloak/%2e%2e/x"),
                    () -> client.kv1Get("secret", "keycloak/a%2Fb"),
                    () -> client.kv1Get("secret", "keycloak/vict%69m/db"),
                    () -> client.kv1Get("secret", "keycloak/a?x=1"),
                    () -> client.kv1Get("secret", "keycloak/a#x"),
                    () -> client.kv1Get("secret", "keycloak//x"),
                    () -> client.kv1Get("../sys", "health"),
                    () -> client.kv1ListKeys("secret", "keycloak/.."),
                    () -> client.kv1Upsert("secret", "keycloak/../x", Map.of("secret", "v")),
                    () -> client.kv1Delete("secret", "keycloak/../x"),
                    () -> client.transitEncrypt("transit", "../../sys/x", new byte[] { 1 }, new byte[0]),
                    () -> client.transitDecrypt("transit/../sys", "k", "vault:v1:x", new byte[0]));
            for (Executable call : calls) {
                Assertions.assertThrows(IllegalArgumentException.class, call);
            }
            Assertions.assertNull(stub.lastPath, "no request sent");
        }
    }

    @Test
    void validPathsKeepWorking() throws Exception {
        try (StubServer stub = new StubServer(200, "{\"data\":{\"keys\":[]}}")) {
            stub.client().kv1ListKeys("secret", "keycloak/a..b");
            Assertions.assertEquals("/v1/secret/keycloak/a..b/", stub.lastRawPath);
            stub.client().kv1Get("team/kv", "keycloak/caf\u00e9/a.b");
            Assertions.assertEquals("/v1/team/kv/keycloak/caf%C3%A9/a.b", stub.lastRawPath);
        }
    }

    @Test
    void baseUrlWithPathIsKept() throws Exception {
        try (StubServer stub = new StubServer(200, "{\"data\":{\"secret\":\"v\"}}")) {
            BaoClient client = new BaoClient(URI.create("http://127.0.0.1:" + stub.port() + "/openbao/"))
                    .withToken("t");
            client.kv1Get("secret", "keycloak/r/x");
            Assertions.assertEquals("/openbao/v1/secret/keycloak/r/x", stub.lastRawPath);
            Assertions.assertThrows(IllegalArgumentException.class, () -> client.kv1Get("secret", "../x"));
        }
    }

    /**
     * Answers every request with the given status and JSON body and records the last request.
     */
    private static final class StubServer implements AutoCloseable {
        private final HttpServer server;
        volatile String lastMethod;
        volatile String lastPath;
        volatile String lastRawPath;
        volatile String lastBody;

        StubServer(int status, String responseBody) throws IOException {
            server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            server.createContext("/", exchange -> {
                lastMethod = exchange.getRequestMethod();
                lastPath = exchange.getRequestURI().getPath();
                lastRawPath = exchange.getRequestURI().getRawPath();
                lastBody = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
                byte[] out = responseBody.getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().set("Content-Type", "application/json");
                if (status == 204) {
                    exchange.sendResponseHeaders(204, -1);
                } else {
                    exchange.sendResponseHeaders(status, out.length);
                    exchange.getResponseBody().write(out);
                }
                exchange.close();
            });
            server.start();
        }

        BaoClient client() {
            return new BaoClient(URI.create("http://127.0.0.1:" + port())).withToken("t");
        }

        int port() {
            return server.getAddress().getPort();
        }

        JsonNode lastJson() throws IOException {
            return MAPPER.readTree(lastBody);
        }

        @Override
        public void close() {
            server.stop(0);
        }
    }

    private static final ObjectMapper MAPPER = new ObjectMapper();

    @Test
    void testWriteEscapesValues() throws Exception {
        List<String> values = List.of("plain", "a\"b", "a\\b", "a\\nb", "line1\nline2", "tab\there", "räksmörgås €",
                "{\"json\": [1, 2]}", "</script>");
        try (StubServer stub = new StubServer(204, "")) {
            for (String value : values) {
                stub.client().kv1Upsert("secret", "keycloak/realm/id", Map.of("secret", value));
                Assertions.assertEquals("/v1/secret/keycloak/realm/id", stub.lastPath);
                Assertions.assertEquals(value, stub.lastJson().get("secret").asText(), "sent body: " + stub.lastBody);
            }
        }
    }

    @Test
    void testWritePlainValuesUnchanged() throws Exception {
        try (StubServer stub = new StubServer(204, "")) {
            stub.client().kv1Upsert("secret", "p", Map.of("secret", "räksmörgås-123_ABC.~!@#$%^&*()+=:;,<>/?'"));
            Assertions.assertEquals("{\"secret\":\"räksmörgås-123_ABC.~!@#$%^&*()+=:;,<>/?'\"}", stub.lastBody);
        }
    }

    @Test
    void testListKeysKv1AndKv2Aligned() throws Exception {
        record Variant(String name, String expectedPath, java.util.function.BiFunction<BaoClient, String, List<String>> list) {
        }
        List<Variant> variants = List.of(
                new Variant("kv1", "/v1/secret/keycloak/realm/", (c, p) -> c.kv1ListKeys("secret", p)),
                new Variant("kv2", "/v1/secret/metadata/keycloak/realm/", (c, p) -> c.kv2ListKeys("secret", p)));

        for (Variant v : variants) {
            try (StubServer stub = new StubServer(200, "{\"data\":{\"keys\":[\"a\",\"b\",\"sub/\"]}}")) {
                Assertions.assertEquals(List.of("a", "b", "sub/"), v.list.apply(stub.client(), "keycloak/realm"), v.name);
                Assertions.assertEquals("LIST", stub.lastMethod, v.name);
                Assertions.assertEquals(v.expectedPath, stub.lastPath, v.name);
            }
            try (StubServer stub = new StubServer(404, "{\"errors\":[]}")) {
                Assertions.assertEquals(List.of(), v.list.apply(stub.client(), "keycloak/realm"), v.name);
            }
            try (StubServer stub = new StubServer(403, "{\"errors\":[\"permission denied\"]}")) {
                BaoClient.BaoClientException ex = Assertions.assertThrows(BaoClient.BaoClientException.class,
                        () -> v.list.apply(stub.client(), "keycloak/realm"), v.name);
                Assertions.assertEquals(403, ex.getStatusCode(), v.name);
            }
            // Null and empty prefix list the mount root.
            try (StubServer stub = new StubServer(200, "{\"data\":{\"keys\":[\"keycloak/\"]}}")) {
                Assertions.assertEquals(List.of("keycloak/"), v.list.apply(stub.client(), null), v.name);
                Assertions.assertEquals(List.of("keycloak/"), v.list.apply(stub.client(), ""), v.name);
            }
        }
    }

    /**
     * OpenBao declares the KVv2 "data" field as a map (TypeMap in path_data.go) and rejects a JSON string in it
     * with HTTP 400.
     */
    @Test
    void testKv2UpsertBody() throws Exception {
        try (StubServer stub = new StubServer(200, "{\"data\":{\"version\":1}}")) {
            stub.client().kv2Upsert("secret", "keycloak/realm/id", Map.of("secret", "a\"b\\c", "other", "x"));
            Assertions.assertEquals("/v1/secret/data/keycloak/realm/id", stub.lastPath);
            JsonNode data = stub.lastJson().get("data");
            Assertions.assertTrue(data.isObject(), "data must be an object, sent: " + stub.lastBody);
            Assertions.assertEquals("a\"b\\c", data.get("secret").asText());
            Assertions.assertEquals("x", data.get("other").asText());
        }
        try (StubServer stub = new StubServer(400, "{\"errors\":[\"no data provided\"]}")) {
            BaoClient.BaoClientException ex = Assertions.assertThrows(BaoClient.BaoClientException.class,
                    () -> stub.client().kv2Upsert("secret", "p", Map.of("k", "v")));
            Assertions.assertEquals(400, ex.getStatusCode());
        }
    }

    @Test
    void testLoginBody() throws Exception {
        Path tokenFile = tempDir.resolve("token");
        Files.writeString(tokenFile, "header.payload.signature");
        try (StubServer stub = new StubServer(200, "{\"auth\":{\"client_token\":\"s.abc\"}}")) {
            stub.client().loginWithKubernetes(tokenFile.toString(), "my\"role");
            Assertions.assertEquals("/v1/auth/kubernetes/login", stub.lastPath);
            Assertions.assertEquals("my\"role", stub.lastJson().get("role").asText());
            Assertions.assertEquals("header.payload.signature", stub.lastJson().get("jwt").asText());
        }
    }

    @Test
    void testTransitEncryptRequestAndResponse() throws Exception {
        try (StubServer stub = new StubServer(200, "{\"data\":{\"ciphertext\":\"vault:v1:abc\",\"key_version\":1}}")) {
            String ciphertext = stub.client().transitEncrypt("transit", "my-key", "hello".getBytes(StandardCharsets.UTF_8),
                    "realm|kid".getBytes(StandardCharsets.UTF_8));
            Assertions.assertEquals("vault:v1:abc", ciphertext);
            Assertions.assertEquals("/v1/transit/encrypt/my-key", stub.lastPath);
            Assertions.assertEquals("aGVsbG8=", stub.lastJson().get("plaintext").asText());
            Assertions.assertEquals("cmVhbG18a2lk", stub.lastJson().get("associated_data").asText());
        }
    }

    /**
     * A successful response without ciphertext must fail, otherwise an empty string would be stored as the key.
     * OpenBao returns such a response when the request path reaches another endpoint, such as transit/keys/.
     */
    @Test
    void testTransitEncryptWithoutCiphertextFails() throws Exception {
        for (String body : List.of("{\"data\":{}}", "{\"data\":{\"ciphertext\":\"\"}}", "{}")) {
            try (StubServer stub = new StubServer(200, body)) {
                BaoClient.BaoClientException ex = Assertions.assertThrows(BaoClient.BaoClientException.class,
                        () -> stub.client().transitEncrypt("transit", "k", new byte[] {1}, new byte[0]));
                Assertions.assertTrue(ex.getMessage().contains("returned no ciphertext"), ex.getMessage());
            }
        }
        try (StubServer stub = new StubServer(204, "")) {
            Assertions.assertThrows(BaoClient.BaoClientException.class,
                    () -> stub.client().transitEncrypt("transit", "k", new byte[] {1}, new byte[0]));
        }
    }

    @Test
    void testTransitDecrypt() throws Exception {
        try (StubServer stub = new StubServer(200, "{\"data\":{\"plaintext\":\"aGVsbG8=\"}}")) {
            byte[] plaintext = stub.client().transitDecrypt("transit", "my-key", "vault:v1:abc", new byte[] {1});
            Assertions.assertEquals("hello", new String(plaintext, StandardCharsets.UTF_8));
            Assertions.assertEquals("/v1/transit/decrypt/my-key", stub.lastPath);
            Assertions.assertEquals("vault:v1:abc", stub.lastJson().get("ciphertext").asText());
            Assertions.assertEquals("AQ==", stub.lastJson().get("associated_data").asText());
        }
        // Empty plaintext is a valid result.
        try (StubServer stub = new StubServer(200, "{\"data\":{\"plaintext\":\"\"}}")) {
            Assertions.assertEquals(0, stub.client().transitDecrypt("transit", "k", "vault:v1:x", new byte[0]).length);
        }
        try (StubServer stub = new StubServer(200, "{\"data\":{}}")) {
            BaoClient.BaoClientException ex = Assertions.assertThrows(BaoClient.BaoClientException.class,
                    () -> stub.client().transitDecrypt("transit", "k", "vault:v1:x", new byte[0]));
            Assertions.assertTrue(ex.getMessage().contains("returned no plaintext"), ex.getMessage());
        }
    }

    @Test
    void testTransitErrorStatus() throws Exception {
        try (StubServer stub = new StubServer(400, "{\"errors\":[\"cipher: message authentication failed\"]}")) {
            BaoClient.BaoClientException ex = Assertions.assertThrows(BaoClient.CiphertextRejectedException.class,
                    () -> stub.client().transitDecrypt("transit", "k", "vault:v1:x", new byte[0]));
            Assertions.assertEquals(400, ex.getStatusCode());
            Assertions.assertTrue(ex.getMessage().contains("message authentication failed"), ex.getMessage());
        }
        for (int status : new int[] { 403, 500, 503 }) {
            try (StubServer stub = new StubServer(status, "{\"errors\":[\"x\"]}")) {
                BaoClient.BaoClientException ex = Assertions.assertThrows(BaoClient.BaoClientException.class,
                        () -> stub.client().transitDecrypt("transit", "k", "vault:v1:x", new byte[0]));
                Assertions.assertFalse(ex instanceof BaoClient.CiphertextRejectedException, "HTTP " + status);
                Assertions.assertEquals(status, ex.getStatusCode());
            }
        }
    }
}
