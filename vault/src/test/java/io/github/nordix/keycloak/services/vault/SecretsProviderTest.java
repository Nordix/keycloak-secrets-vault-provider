/**
 * Copyright (c) 2026 OpenInfra Foundation Europe and others.
 *
 * All rights reserved. This program and the accompanying materials
 * are made available under the terms of the Apache License, Version 2.0
 * which accompanies this distribution, and is available at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
package io.github.nordix.keycloak.services.vault;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.vault.VaultRawSecret;

import com.sun.net.httpserver.HttpServer;

import io.github.nordix.baoclient.AuthenticatedBaoClient;

/**
 * The vault SPI is also called by background jobs such as LDAP sync, where Keycloak does not reject realm names that
 * are dot segments, so the provider must not build a request path from them.
 */
class SecretsProviderTest {

    private HttpServer server;
    private final List<String> rawPaths = new CopyOnWriteArrayList<>();
    private AuthenticatedBaoClient client;

    @BeforeEach
    void start() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            rawPaths.add(exchange.getRequestURI().getRawPath());
            byte[] out = "{\"data\":{\"secret\":\"value\"}}".getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, out.length);
            exchange.getResponseBody().write(out);
            exchange.close();
        });
        server.start();
        client = AuthenticatedBaoClient.fromOptions(Map.of(
                "address", "http://127.0.0.1:" + server.getAddress().getPort(),
                "auth-method", "token",
                "token", "test-token")::get);
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    @Test
    void realmNamesThatChangeThePathAreRejectedWithoutRequest() {
        for (String realm : List.of("..", ".", "x%2Fy", "x%2fy", "%2E%2E", "x%5Cy", "50%", "vict%69m", "a/b")) {
            SecretsProvider provider = provider(realm);
            // An empty result would make Keycloak use the literal "${vault.ldapbind}" as the secret.
            Assertions.assertThrows(RuntimeException.class, () -> provider.obtainSecret("ldapbind"), realm);
        }
        Assertions.assertEquals(List.of(), rawPaths);
    }

    @Test
    void secretIdsThatAreDotSegmentsAreRejectedWithoutRequest() {
        SecretsProvider provider = provider("tenant");
        for (String id : List.of(".", "..", "..:secret", ".:secret")) {
            Assertions.assertThrows(RuntimeException.class, () -> provider.obtainSecret(id), id);
        }
        Assertions.assertEquals(List.of(), rawPaths);
    }

    @Test
    void otherRealmNamesKeepWorking() {
        for (String realm : List.of("tenant", "café", "a..b")) {
            VaultRawSecret secret = provider(realm).obtainSecret("db.password");
            Assertions.assertTrue(secret.get().isPresent(), realm);
        }
        Assertions.assertEquals(List.of("/v1/secret/keycloak/tenant/db.password",
                "/v1/secret/keycloak/caf%C3%A9/db.password",
                "/v1/secret/keycloak/a..b/db.password"), rawPaths);
    }

    private SecretsProvider provider(String realm) {
        return new SecretsProvider(realm, client, "secret", "keycloak/%realm%", null, null);
    }
}
