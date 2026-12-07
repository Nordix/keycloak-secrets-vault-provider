/**
 * Copyright (c) 2026 OpenInfra Foundation Europe and others.
 *
 * All rights reserved. This program and the accompanying materials
 * are made available under the terms of the Apache License, Version 2.0
 * which accompanies this distribution, and is available at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
package io.github.nordix.keycloak.services.keys;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import io.github.nordix.baoclient.AuthenticatedBaoClient;
import io.github.nordix.baoclient.BaoClient;

/**
 * Tests against a stub Transit. Decrypt returns the base64url text of "plain-" + ciphertext, which
 * {@link KeyDecoder#SECRET_BYTES} decodes and {@link KeyDecoder#RSA_PEM} rejects. Ciphertext "slow" waits until the
 * test releases it, "fail-once" fails with HTTP 400 on its first decrypt, and "sealed" always fails with HTTP 503.
 */
class RealmKeyProtectionTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private HttpServer server;
    private final ExecutorService serverThreads = Executors.newCachedThreadPool();
    private final ExecutorService callers = Executors.newCachedThreadPool();
    private final Map<String, AtomicInteger> decrypts = new ConcurrentHashMap<>();
    private final CountDownLatch slowEntered = new CountDownLatch(1);
    private final CountDownLatch releaseSlow = new CountDownLatch(1);
    private RealmKeyProtection protection;

    @BeforeEach
    void start() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(serverThreads);
        server.createContext("/v1/transit/decrypt/k", this::decrypt);
        server.start();
        AuthenticatedBaoClient client = AuthenticatedBaoClient.fromOptions(Map.of(
                "address", "http://127.0.0.1:" + server.getAddress().getPort(),
                "auth-method", "token",
                "token", "test-token")::get);
        protection = new RealmKeyProtection(client, "transit", "k");
    }

    @AfterEach
    void stop() {
        releaseSlow.countDown();
        server.stop(0);
        serverThreads.shutdownNow();
        callers.shutdownNow();
    }

    @Test
    void concurrentCallersShareOneTransitCall() throws Exception {
        Future<String> first = callers.submit(() -> decrypt("slow"));
        Assertions.assertTrue(slowEntered.await(5, TimeUnit.SECONDS));
        Future<String> second = callers.submit(() -> decrypt("slow"));
        Thread.sleep(200);
        releaseSlow.countDown();

        Assertions.assertEquals("plain-slow", first.get(5, TimeUnit.SECONDS));
        Assertions.assertEquals("plain-slow", second.get(5, TimeUnit.SECONDS));
        Assertions.assertEquals(1, decrypts.get("slow").get());
    }

    @Test
    void slowDecryptDoesNotBlockOtherCiphertext() throws Exception {
        Future<String> slow = callers.submit(() -> decrypt("slow"));
        Assertions.assertTrue(slowEntered.await(5, TimeUnit.SECONDS));

        // "k|fast-0" and "k|slow" fall into the same bin of a 16-bin ConcurrentHashMap, whose computeIfAbsent
        // would hold the bin lock during the slow call.
        Assertions.assertTimeoutPreemptively(Duration.ofSeconds(2),
                () -> Assertions.assertEquals("plain-fast-0", decrypt("fast-0")));
        Assertions.assertFalse(slow.isDone());
        releaseSlow.countDown();
        Assertions.assertEquals("plain-slow", slow.get(5, TimeUnit.SECONDS));
    }

    @Test
    void failedDecryptIsNotCached() {
        UnusableKeyMaterialException e = Assertions.assertThrows(UnusableKeyMaterialException.class,
                () -> decrypt("fail-once"));
        Assertions.assertInstanceOf(BaoClient.CiphertextRejectedException.class, e.getCause());

        Assertions.assertEquals("plain-fail-once", decrypt("fail-once"));
        Assertions.assertEquals("plain-fail-once", decrypt("fail-once"));
        Assertions.assertEquals(2, decrypts.get("fail-once").get());
    }

    @Test
    void outageIsNotReportedAsUnusableKeyMaterial() throws IOException {
        BaoClient.BaoClientException e = Assertions.assertThrows(BaoClient.BaoClientException.class,
                () -> decrypt("sealed"));
        Assertions.assertEquals(503, e.getStatusCode());
        Assertions.assertFalse(e instanceof BaoClient.CiphertextRejectedException);

        int closedPort;
        try (ServerSocket socket = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            closedPort = socket.getLocalPort();
        }
        RealmKeyProtection unreachable = new RealmKeyProtection(AuthenticatedBaoClient.fromOptions(Map.of(
                "address", "http://127.0.0.1:" + closedPort,
                "auth-method", "token",
                "token", "test-token")::get), "transit", "k");
        RuntimeException failure = Assertions.assertThrows(RuntimeException.class,
                () -> unreachable.decrypt("x", "k", "test", KeyDecoder.SECRET_BYTES));
        Assertions.assertFalse(failure instanceof UnusableKeyMaterialException, failure.toString());
    }

    @Test
    void eachDecoderGetsTheSameResultWhateverWasDecodedBefore() {
        Assertions.assertEquals("plain-a", decrypt("a"));
        Assertions.assertThrows(UnusableKeyMaterialException.class,
                () -> protection.decrypt("a", "k", "test", KeyDecoder.RSA_PEM));

        Assertions.assertThrows(UnusableKeyMaterialException.class,
                () -> protection.decrypt("b", "k", "test", KeyDecoder.RSA_PEM));
        Assertions.assertEquals("plain-b", decrypt("b"));

        Assertions.assertEquals(1, decrypts.get("a").get());
        Assertions.assertEquals(1, decrypts.get("b").get());
    }

    @Test
    void storedKeyNameIsNotFollowed() {
        Assertions.assertEquals("plain-x", text(protection.decrypt("x", "../../sys/health", "test",
                KeyDecoder.SECRET_BYTES)));
        Assertions.assertEquals(1, decrypts.get("x").get());
    }

    private String decrypt(String ciphertext) {
        return text(protection.decrypt(ciphertext, "k", "test", KeyDecoder.SECRET_BYTES));
    }

    private static String text(byte[] bytes) {
        return new String(bytes, StandardCharsets.UTF_8);
    }

    private void decrypt(HttpExchange exchange) throws IOException {
        JsonNode body = MAPPER.readTree(exchange.getRequestBody());
        String ciphertext = body.path("ciphertext").asText();
        int count = decrypts.computeIfAbsent(ciphertext, c -> new AtomicInteger()).incrementAndGet();
        if ("sealed".equals(ciphertext)) {
            respond(exchange, 503, "{\"errors\":[\"Vault is sealed\"]}");
            return;
        }
        if ("slow".equals(ciphertext)) {
            slowEntered.countDown();
            try {
                releaseSlow.await(10, TimeUnit.SECONDS);
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
            }
        }
        if ("fail-once".equals(ciphertext) && count == 1) {
            respond(exchange, 400, "{\"errors\":[\"cipher: message authentication failed\"]}");
            return;
        }
        String text = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(("plain-" + ciphertext).getBytes(StandardCharsets.UTF_8));
        String plaintext = Base64.getEncoder().encodeToString(text.getBytes(StandardCharsets.UTF_8));
        respond(exchange, 200, "{\"data\":{\"plaintext\":\"" + plaintext + "\"}}");
    }

    private static void respond(HttpExchange exchange, int status, String body) throws IOException {
        byte[] out = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, out.length);
        exchange.getResponseBody().write(out);
        exchange.close();
    }
}
