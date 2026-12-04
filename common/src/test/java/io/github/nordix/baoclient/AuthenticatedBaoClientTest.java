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
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;

/**
 * Tests against a stub OpenBao. The stub issues tokens tok-1, tok-2 and so on at Kubernetes login. Reading
 * secret/x returns the token that was sent, or HTTP 403 if the token is revoked.
 */
class AuthenticatedBaoClientTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    @TempDir
    Path tempDir;

    private HttpServer server;
    private final AtomicInteger issued = new AtomicInteger();
    private final List<String> loginJwts = new CopyOnWriteArrayList<>();
    private final Set<String> revoked = ConcurrentHashMap.newKeySet();
    private volatile long leaseSeconds = 100;
    private final MutableClock clock = new MutableClock();
    private Path serviceAccountFile;
    private final Set<Integer> clientPorts = ConcurrentHashMap.newKeySet();
    private final AtomicInteger redirectTargetHits = new AtomicInteger();

    @BeforeEach
    void startServer() throws IOException {
        serviceAccountFile = tempDir.resolve("token");
        Files.writeString(serviceAccountFile, "sa-jwt-1");
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/v1/auth/kubernetes/login", exchange -> {
            Map<?, ?> body = MAPPER.readValue(exchange.getRequestBody(), Map.class);
            loginJwts.add((String) body.get("jwt"));
            String token = "tok-" + issued.incrementAndGet();
            respond(exchange, 200, Map.of("auth", Map.of("client_token", token, "lease_duration", leaseSeconds)));
        });
        server.createContext("/v1/secret/x", exchange -> {
            clientPorts.add(exchange.getRemoteAddress().getPort());
            String token = exchange.getRequestHeaders().getFirst("X-Vault-Token");
            if (token == null || revoked.contains(token)) {
                respond(exchange, 403, Map.of("errors", List.of("permission denied")));
            } else {
                respond(exchange, 200, Map.of("data", Map.of("token", token)));
            }
        });
        server.createContext("/v1/secret/redirect", exchange -> {
            exchange.getResponseHeaders().set("Location", "/v1/secret/target");
            respond(exchange, 307, Map.of());
        });
        server.createContext("/v1/secret/target", exchange -> {
            redirectTargetHits.incrementAndGet();
            respond(exchange, 200, Map.of("data", Map.of("token", "redirected")));
        });
        server.start();
    }

    @AfterEach
    void stopServer() {
        server.stop(0);
    }

    @Test
    void reusesTokenAcrossCalls() {
        AuthenticatedBaoClient client = kubernetesClient();

        Assertions.assertEquals("tok-1", read(client));
        Assertions.assertEquals("tok-1", read(client));
        Assertions.assertEquals("tok-1", read(client));
        Assertions.assertEquals(1, client.logins());
    }

    @Test
    void logsInAgainAfterThreeQuartersOfLease() {
        AuthenticatedBaoClient client = kubernetesClient();
        Assertions.assertEquals("tok-1", read(client));

        clock.advance(Duration.ofSeconds(74));
        Assertions.assertEquals("tok-1", read(client));
        clock.advance(Duration.ofSeconds(2));
        Assertions.assertEquals("tok-2", read(client));
        Assertions.assertEquals(2, client.logins());
    }

    @Test
    void tokenWithoutLeaseIsNotRenewed() {
        leaseSeconds = 0;
        AuthenticatedBaoClient client = kubernetesClient();
        read(client);

        clock.advance(Duration.ofDays(365));
        Assertions.assertEquals("tok-1", read(client));
        Assertions.assertEquals(1, client.logins());
    }

    @Test
    void logsInAgainOn403AndRetriesOnce() {
        AuthenticatedBaoClient client = kubernetesClient();
        read(client);
        revoked.add("tok-1");

        Assertions.assertEquals("tok-2", read(client));
        Assertions.assertEquals("tok-2", read(client));
        Assertions.assertEquals(2, client.logins());
    }

    @Test
    void persistent403FailsAfterOneRetry() {
        AuthenticatedBaoClient client = kubernetesClient();
        revoked.add("tok-1");
        revoked.add("tok-2");

        BaoClient.BaoClientException e = Assertions.assertThrows(BaoClient.BaoClientException.class,
                () -> read(client));
        Assertions.assertEquals(403, e.getStatusCode());
        Assertions.assertEquals(2, client.logins());
    }

    @Test
    void readsServiceAccountFileAtEveryLogin() throws IOException {
        AuthenticatedBaoClient client = kubernetesClient();
        read(client);
        Files.writeString(serviceAccountFile, "sa-jwt-2"); // kubelet rotated the projected token
        clock.advance(Duration.ofSeconds(80));
        read(client);

        Assertions.assertEquals(List.of("sa-jwt-1", "sa-jwt-2"), loginJwts);
    }

    @Test
    void tokenAuthUsesStaticTokenWithoutLogin() {
        Map<String, String> options = baseOptions();
        options.put("auth-method", "token");
        options.put("token", "static-token");
        AuthenticatedBaoClient client = AuthenticatedBaoClient.fromOptions(options::get, clock);

        Assertions.assertEquals("static-token", read(client));
        revoked.add("static-token");
        BaoClient.BaoClientException e = Assertions.assertThrows(BaoClient.BaoClientException.class,
                () -> read(client));
        Assertions.assertEquals(403, e.getStatusCode());
        Assertions.assertTrue(loginJwts.isEmpty());
    }

    @Test
    void failedLoginIsRetriedOnNextCall() throws IOException {
        Files.delete(serviceAccountFile);
        AuthenticatedBaoClient client = kubernetesClient();
        Assertions.assertThrows(BaoClient.BaoClientException.class, () -> read(client));

        Files.writeString(serviceAccountFile, "sa-jwt-1");
        Assertions.assertEquals("tok-1", read(client));
    }

    @Test
    void reusesConnectionAcrossCallsAndLogins() {
        AuthenticatedBaoClient client = kubernetesClient();
        read(client);
        read(client);
        clock.advance(Duration.ofSeconds(80));
        Assertions.assertEquals("tok-2", read(client));

        Assertions.assertEquals(1, clientPorts.size(), "client ports " + clientPorts);
    }

    @Test
    void doesNotFollowRedirects() {
        AuthenticatedBaoClient client = kubernetesClient();

        BaoClient.BaoClientException e = Assertions.assertThrows(BaoClient.BaoClientException.class,
                () -> client.call(c -> c.kv1Get("secret", "redirect")));
        Assertions.assertEquals(307, e.getStatusCode());
        Assertions.assertEquals(0, redirectTargetHits.get());
    }

    @Test
    void validatesOptions() {
        assertInvalid(Map.of(), "address", "must be provided");
        InvalidOptionException url = Assertions.assertThrows(InvalidOptionException.class,
                () -> AuthenticatedBaoClient.fromOptions(Map.of("address", "http://x y")::get));
        Assertions.assertEquals("address", url.option());
        Assertions.assertTrue(url.problem().startsWith("is not a valid URL: "), url.problem());
        assertInvalid(Map.of("address", "http://x"), "role", "must be provided for auth-method kubernetes");
        assertInvalid(Map.of("address", "http://x", "auth-method", "token"),
                "token", "must be provided for auth-method token");
        assertInvalid(Map.of("address", "http://x", "auth-method", "userpass"),
                "auth-method", "must be kubernetes or token, got 'userpass'");
        assertInvalid(Map.of("address", "http://x", "role", "r", "request-timeout-seconds", "ten"),
                "request-timeout-seconds", "must be an integer, got 'ten'");
        assertInvalid(Map.of("address", "http://x", "role", "r", "ca-certificate-file", "/nonexistent/ca.pem"),
                "ca-certificate-file", "does not exist or is not readable: /nonexistent/ca.pem");
    }

    @Test
    void describeHasNoToken() {
        Map<String, String> options = baseOptions();
        options.put("auth-method", "token");
        options.put("token", "static-token");
        String description = AuthenticatedBaoClient.fromOptions(options::get, clock).describe();

        Assertions.assertFalse(description.contains("static-token"), description);
        Assertions.assertTrue(description.contains("auth-method=token"), description);
    }

    private AuthenticatedBaoClient kubernetesClient() {
        Map<String, String> options = baseOptions();
        options.put("role", "test-role");
        options.put("service-account-file", serviceAccountFile.toString());
        return AuthenticatedBaoClient.fromOptions(options::get, clock);
    }

    private Map<String, String> baseOptions() {
        Map<String, String> options = new HashMap<>();
        options.put("address", "http://127.0.0.1:" + server.getAddress().getPort());
        return options;
    }

    private static String read(AuthenticatedBaoClient client) {
        return client.call(c -> c.kv1Get("secret", "x")).get("token");
    }

    private static void assertInvalid(Map<String, String> options, String option, String problem) {
        InvalidOptionException e = Assertions.assertThrows(InvalidOptionException.class,
                () -> AuthenticatedBaoClient.fromOptions(options::get));
        Assertions.assertEquals(option, e.option());
        Assertions.assertEquals(problem, e.problem());
    }

    private static void respond(com.sun.net.httpserver.HttpExchange exchange, int status, Object body)
            throws IOException {
        byte[] out = MAPPER.writeValueAsString(body).getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, out.length);
        exchange.getResponseBody().write(out);
        exchange.close();
    }

    private static final class MutableClock extends Clock {
        private volatile Instant now = Instant.parse("2026-01-01T00:00:00Z");

        void advance(Duration duration) {
            now = now.plus(duration);
        }

        @Override
        public Instant instant() {
            return now;
        }

        @Override
        public ZoneId getZone() {
            return ZoneId.of("UTC");
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }
    }
}
