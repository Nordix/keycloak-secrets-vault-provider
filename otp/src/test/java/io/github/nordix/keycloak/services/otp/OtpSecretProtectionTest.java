/**
 * Copyright (c) 2026 OpenInfra Foundation Europe and others.
 *
 * All rights reserved. This program and the accompanying materials
 * are made available under the terms of the Apache License, Version 2.0
 * which accompanies this distribution, and is available at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
package io.github.nordix.keycloak.services.otp;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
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

/**
 * Tests against a stub Transit that keeps encrypted values in memory. While the test holds the gate, encrypt
 * calls wait inside the stub.
 */
class OtpSecretProtectionTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private HttpServer server;
    private final ExecutorService serverThreads = Executors.newCachedThreadPool();
    private final ExecutorService callers = Executors.newCachedThreadPool();
    private final Map<String, String> stored = new ConcurrentHashMap<>();
    private final AtomicInteger encrypts = new AtomicInteger();
    private volatile CountDownLatch encryptsInFlight = new CountDownLatch(0);
    private volatile CountDownLatch gate = new CountDownLatch(0);
    private AuthenticatedBaoClient client;

    @BeforeEach
    void start() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(serverThreads);
        server.createContext("/v1/transit/encrypt/k", this::encrypt);
        server.createContext("/v1/transit/decrypt/k", this::decrypt);
        server.start();
        client = AuthenticatedBaoClient.fromOptions(Map.of(
                "address", "http://127.0.0.1:" + server.getAddress().getPort(),
                "auth-method", "token",
                "token", "test-token")::get);
    }

    @AfterEach
    void stop() {
        gate.countDown();
        server.stop(0);
        serverThreads.shutdownNow();
        callers.shutdownNow();
    }

    @Test
    void seedIsSharedUntilMaxUses() {
        OtpSecretProtection protection = new OtpSecretProtection(client, "transit", "k", 2, 100);
        String a = protection.encrypt("secret-a");
        String b = protection.encrypt("secret-b");
        String c = protection.encrypt("secret-c");

        Assertions.assertEquals(2, encrypts.get());
        Assertions.assertEquals(wrappedSeed(a), wrappedSeed(b));
        Assertions.assertNotEquals(wrappedSeed(b), wrappedSeed(c));
        protection.clearSeedCache();
        Assertions.assertEquals("secret-a", protection.decrypt(a));
        Assertions.assertEquals("secret-c", protection.decrypt(c));
    }

    @Test
    void newSeedsAreWrappedInParallel() throws Exception {
        OtpSecretProtection protection = new OtpSecretProtection(client, "transit", "k", 1, 100);
        encryptsInFlight = new CountDownLatch(2);
        gate = new CountDownLatch(1);

        Future<String> first = callers.submit(() -> protection.encrypt("secret-1"));
        Future<String> second = callers.submit(() -> protection.encrypt("secret-2"));

        Assertions.assertTrue(encryptsInFlight.await(5, TimeUnit.SECONDS),
                "both Transit encrypt calls should run at the same time");
        gate.countDown();
        Assertions.assertEquals("secret-1", protection.decrypt(first.get(5, TimeUnit.SECONDS)));
        Assertions.assertEquals("secret-2", protection.decrypt(second.get(5, TimeUnit.SECONDS)));
    }

    @Test
    void storedKeyNameIsNotFollowed() {
        OtpSecretProtection protection = new OtpSecretProtection(client, "transit", "k", 1, 100);
        String value = protection.encrypt("secret");
        String[] parts = value.split("\\|");
        parts[1] = "../../sys/health";
        protection.clearSeedCache();

        Assertions.assertEquals("secret", protection.decrypt(String.join("|", parts)));
    }

    @Test
    void unusableValuesAreRejected() {
        OtpSecretProtection protection = new OtpSecretProtection(client, "transit", "k", 1, 100);
        String[] parts = protection.encrypt("secret").split("\\|");
        String nonce = parts[4];
        String otherNonce = nonce.substring(0, 5) + (nonce.charAt(5) == 'A' ? 'B' : 'A') + nonce.substring(6);

        for (String value : new String[] {
                String.join("|", parts[0], parts[1], "vault:v1:unknown", parts[3], parts[4]),
                String.join("|", parts[0], parts[1], parts[2], parts[3], otherNonce),
                String.join("|", parts[0], parts[1], parts[2]),
                String.join("|", parts[0], parts[1], parts[2], "not base64!", parts[4]) }) {
            Assertions.assertThrows(OtpSecretProtection.UnusableSecretException.class,
                    () -> protection.decrypt(value), value);
        }
    }

    @Test
    void outageIsNotReportedAsUnusableValue() {
        OtpSecretProtection protection = new OtpSecretProtection(client, "transit", "k", 1, 100);
        String[] parts = protection.encrypt("secret").split("\\|");
        String value = String.join("|", parts[0], parts[1], "vault:v1:outage", parts[3], parts[4]);

        RuntimeException e = Assertions.assertThrows(RuntimeException.class, () -> protection.decrypt(value));
        Assertions.assertFalse(e instanceof OtpSecretProtection.UnusableSecretException, e.toString());
    }

    private static String wrappedSeed(String value) {
        return value.split("\\|")[2];
    }

    private void encrypt(HttpExchange exchange) throws IOException {
        JsonNode body = MAPPER.readTree(exchange.getRequestBody());
        String ciphertext = "vault:v1:" + encrypts.incrementAndGet();
        stored.put(ciphertext, body.path("plaintext").asText());
        encryptsInFlight.countDown();
        try {
            gate.await(10, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        respond(exchange, 200, "{\"data\":{\"ciphertext\":\"" + ciphertext + "\"}}");
    }

    /** Unknown ciphertext gets 400 like Transit, and "vault:v1:outage" gets 503. */
    private void decrypt(HttpExchange exchange) throws IOException {
        JsonNode body = MAPPER.readTree(exchange.getRequestBody());
        String ciphertext = body.path("ciphertext").asText();
        String plaintext = stored.get(ciphertext);
        if ("vault:v1:outage".equals(ciphertext)) {
            respond(exchange, 503, "{\"errors\":[\"Vault is sealed\"]}");
        } else if (plaintext == null) {
            respond(exchange, 400, "{\"errors\":[\"invalid ciphertext\"]}");
        } else {
            respond(exchange, 200, "{\"data\":{\"plaintext\":\"" + plaintext + "\"}}");
        }
    }

    private static void respond(HttpExchange exchange, int status, String body) throws IOException {
        byte[] out = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, out.length);
        exchange.getResponseBody().write(out);
        exchange.close();
    }
}
