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
import java.nio.file.attribute.FileTime;
import java.security.KeyStore;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.util.Map;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;

import fi.protonode.certy.Credential;

/** Tests against a stub OpenBao over HTTPS whose server certificate is replaced by one from another CA. */
class AuthenticatedBaoClientTlsTest {

    @TempDir
    Path tempDir;

    private HttpsServer server;
    private final MutableClock clock = new MutableClock();

    @AfterEach
    void stopServer() {
        if (server != null) {
            server.stop(0);
        }
    }

    @Test
    void trustsRotatedCaFromNextLogin() throws Exception {
        Credential caA = new Credential().subject("CN=ca-a");
        Credential caB = new Credential().subject("CN=ca-b");
        Path caFile = tempDir.resolve("ca.pem");
        caA.writeCertificateAsPem(caFile);
        Path serviceAccountFile = tempDir.resolve("token");
        Files.writeString(serviceAccountFile, "sa-jwt");

        int port = startServer(0, serverCertificate(caA));
        AuthenticatedBaoClient client = AuthenticatedBaoClient.fromOptions(Map.of(
                "address", "https://127.0.0.1:" + port,
                "ca-certificate-file", caFile.toString(),
                "role", "test-role",
                "service-account-file", serviceAccountFile.toString())::get, clock);
        Assertions.assertEquals("ok", read(client));

        // The server now presents a certificate of CA B, which the client does not trust yet.
        server.stop(0);
        startServer(port, serverCertificate(caB));
        Assertions.assertThrows(RestClient.RestClientException.class, () -> read(client));

        caB.writeCertificateAsPem(caFile);
        Files.setLastModifiedTime(caFile, FileTime.from(Instant.now().plusSeconds(60)));
        clock.advance(Duration.ofSeconds(80));
        Assertions.assertEquals("ok", read(client));
    }

    private static Credential serverCertificate(Credential ca) {
        return new Credential().subject("CN=openbao").subjectAltName("IP:127.0.0.1").issuer(ca);
    }

    private int startServer(int port, Credential certificate) throws Exception {
        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        keyStore.load(null, null);
        keyStore.setKeyEntry("server", certificate.getPrivateKey(), new char[0], certificate.getCertificates());
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(keyStore, new char[0]);
        SSLContext sslContext = SSLContext.getInstance("TLS");
        sslContext.init(kmf.getKeyManagers(), null, null);

        server = HttpsServer.create(new InetSocketAddress("127.0.0.1", port), 0);
        server.setHttpsConfigurator(new HttpsConfigurator(sslContext));
        server.createContext("/v1/auth/kubernetes/login", exchange -> respond(exchange,
                "{\"auth\":{\"client_token\":\"tok\",\"lease_duration\":100}}"));
        server.createContext("/v1/secret/x", exchange -> respond(exchange, "{\"data\":{\"value\":\"ok\"}}"));
        server.start();
        return server.getAddress().getPort();
    }

    private static String read(AuthenticatedBaoClient client) {
        return client.call(c -> c.kv1Get("secret", "x")).get("value");
    }

    private static void respond(HttpExchange exchange, String body) throws IOException {
        byte[] out = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(200, out.length);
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
