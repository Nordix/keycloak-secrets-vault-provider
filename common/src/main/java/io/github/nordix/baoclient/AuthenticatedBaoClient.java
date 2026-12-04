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
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.nio.file.attribute.FileTime;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.function.Function;
import java.util.function.Supplier;

import org.jboss.logging.Logger;

/**
 * Calls OpenBao with a login token that is reused across calls.
 * <p>
 * With Kubernetes auth, the service account token file is read again at every login because the kubelet rotates
 * projected tokens. The client logs in again when 3/4 of the token lease has passed. If a call fails with HTTP 403,
 * the token may have been revoked or expired early, so the client logs in again and retries the call once.
 * Token auth uses a static token that is never renewed and is meant for development and testing only.
 * <p>
 * Each login creates a new {@link BaoClient}, so calls running on other threads keep using their old client
 * until they finish. All BaoClients share one HTTP client, and with it the connection pool.
 */
public final class AuthenticatedBaoClient {

    private static Logger logger = Logger.getLogger(AuthenticatedBaoClient.class);

    public static final String AUTH_KUBERNETES = "kubernetes";
    public static final String AUTH_TOKEN = "token";
    public static final String DEFAULT_SERVICE_ACCOUNT_FILE = "/var/run/secrets/kubernetes.io/serviceaccount/token";

    private final Supplier<BaoClient> clientFactory;
    private final String authMethod;
    private final String serviceAccountFile;
    private final String role;
    private final String token;
    private final Clock clock;
    private final String description;

    private volatile Session session;
    private long logins;

    AuthenticatedBaoClient(Supplier<BaoClient> clientFactory, String authMethod, String serviceAccountFile,
            String role, String token, Clock clock, String description) {
        this.clientFactory = clientFactory;
        this.authMethod = authMethod;
        this.serviceAccountFile = serviceAccountFile;
        this.role = role;
        this.token = token;
        this.clock = clock;
        this.description = description;
    }

    /**
     * @param option Returns null for an unset option.
     * @throws InvalidOptionException if an option is missing or invalid.
     */
    public static AuthenticatedBaoClient fromOptions(Function<String, String> option) {
        return fromOptions(option, Clock.systemUTC());
    }

    static AuthenticatedBaoClient fromOptions(Function<String, String> option, Clock clock) {
        String address = option.apply("address");
        if (address == null || address.isBlank()) {
            throw new InvalidOptionException("address", "must be provided");
        }
        URI uri;
        try {
            uri = URI.create(address);
        } catch (IllegalArgumentException e) {
            throw new InvalidOptionException("address", "is not a valid URL: " + e.getMessage());
        }
        String caCertificateFile = option.apply("ca-certificate-file");
        Duration connectTimeout = Duration.ofSeconds(intOption(option, "connect-timeout-seconds", 3));
        Duration requestTimeout = Duration.ofSeconds(intOption(option, "request-timeout-seconds", 10));
        String authMethod = valueOr(option.apply("auth-method"), AUTH_KUBERNETES);
        String serviceAccountFile = valueOr(option.apply("service-account-file"), DEFAULT_SERVICE_ACCOUNT_FILE);
        String role = option.apply("role");
        String token = option.apply("token");

        switch (authMethod) {
            case AUTH_KUBERNETES:
                if (role == null || role.isBlank()) {
                    throw new InvalidOptionException("role", "must be provided for auth-method " + AUTH_KUBERNETES);
                }
                break;
            case AUTH_TOKEN:
                if (token == null || token.isBlank()) {
                    throw new InvalidOptionException("token", "must be provided for auth-method " + AUTH_TOKEN);
                }
                break;
            default:
                throw new InvalidOptionException("auth-method", "must be " + AUTH_KUBERNETES + " or " + AUTH_TOKEN
                        + ", got '" + authMethod + "'");
        }
        if (caCertificateFile != null && !Files.isReadable(Paths.get(caCertificateFile))) {
            throw new InvalidOptionException("ca-certificate-file", "does not exist or is not readable: "
                    + caCertificateFile);
        }
        if ("https".equalsIgnoreCase(uri.getScheme()) && caCertificateFile == null) {
            logger.warnf("No CA certificate file for %s, using the JVM trust store", uri);
        }

        SharedHttpClient httpClient = new SharedHttpClient(connectTimeout, caCertificateFile);
        Supplier<BaoClient> factory = () -> new BaoClient(uri).withHttpClient(httpClient.get())
                .withRequestTimeout(requestTimeout);
        String description = "address=" + uri + " auth-method=" + authMethod
                + (AUTH_KUBERNETES.equals(authMethod) ? " role=" + role + " service-account-file=" + serviceAccountFile
                        : "");
        return new AuthenticatedBaoClient(factory, authMethod, serviceAccountFile, role, token, clock, description);
    }

    /**
     * On HTTP 403 with Kubernetes auth, logs in again and retries the operation once.
     *
     * @throws BaoClientException if login or the operation fails.
     */
    public <T> T call(Function<BaoClient, T> operation) {
        Session current = currentSession();
        try {
            return operation.apply(current.client);
        } catch (BaoClient.BaoClientException e) {
            if (e.getStatusCode() != 403 || !AUTH_KUBERNETES.equals(authMethod)) {
                throw e;
            }
            logger.debugf("OpenBao returned 403, logging in again: %s", e.getMessage());
            return operation.apply(relogin(current).client);
        }
    }

    /** Connection and auth settings without secrets, for logging. */
    public String describe() {
        return description;
    }

    /** For tests. */
    public synchronized long logins() {
        return logins;
    }

    private Session currentSession() {
        Session current = session;
        if (current != null && !current.needsRefresh(clock.instant())) {
            return current;
        }
        return relogin(current);
    }

    /** Logs in unless another thread already replaced {@code stale}. */
    private synchronized Session relogin(Session stale) {
        Session current = session;
        if (current != stale && current != null && !current.needsRefresh(clock.instant())) {
            return current;
        }
        session = login();
        return session;
    }

    private Session login() {
        BaoClient client = clientFactory.get();
        if (AUTH_TOKEN.equals(authMethod)) {
            client.withToken(token);
            logins++;
            return new Session(client, null);
        }
        Instant start = clock.instant();
        try {
            client.loginWithKubernetes(serviceAccountFile, role);
        } catch (IOException e) {
            throw new BaoClient.BaoClientException("Failed to read service account token file " + serviceAccountFile
                    + ": " + e.getMessage(), e);
        }
        logins++;
        long lease = client.getTokenLeaseSeconds();
        // Renew after 3/4 of the lease, counted from before the login request. Tokens without expiry are not renewed.
        Instant refreshAt = lease > 0 ? start.plusMillis(lease * 750) : null;
        logger.debugf("Logged in to OpenBao with role %s, token lease %d s", role, lease);
        return new Session(client, refreshAt);
    }

    private static int intOption(Function<String, String> option, String name, int defaultValue) {
        String value = option.apply(name);
        if (value == null) {
            return defaultValue;
        }
        try {
            return Integer.parseInt(value.trim());
        } catch (NumberFormatException e) {
            throw new InvalidOptionException(name, "must be an integer, got '" + value + "'");
        }
    }

    private static String valueOr(String value, String defaultValue) {
        return value == null || value.isBlank() ? defaultValue : value;
    }

    /** A null refreshAt means the token is not renewed. */
    private static final class Session {
        final BaoClient client;
        final Instant refreshAt;

        Session(BaoClient client, Instant refreshAt) {
            this.client = client;
            this.refreshAt = refreshAt;
        }

        boolean needsRefresh(Instant now) {
            return refreshAt != null && !now.isBefore(refreshAt);
        }
    }

    /**
     * One HTTP client for all logins. It is rebuilt when the CA file changes, which is checked at login, so a
     * rotated CA is trusted from the next login on.
     */
    private static final class SharedHttpClient {
        private final Duration connectTimeout;
        private final String caCertificateFile;
        private HttpClient client;
        private FileTime builtFor;

        SharedHttpClient(Duration connectTimeout, String caCertificateFile) {
            this.connectTimeout = connectTimeout;
            this.caCertificateFile = caCertificateFile;
        }

        synchronized HttpClient get() {
            FileTime modified = caModified();
            if (client == null || !Objects.equals(modified, builtFor)) {
                if (client != null) {
                    logger.infof("CA certificate file %s changed, creating a new HTTP client", caCertificateFile);
                }
                client = RestClient.newHttpClient(connectTimeout, caCertificateFile);
                builtFor = modified;
            }
            return client;
        }

        private FileTime caModified() {
            if (caCertificateFile == null) {
                return null;
            }
            try {
                return Files.getLastModifiedTime(Paths.get(caCertificateFile));
            } catch (IOException e) {
                // Keep the current client; building a new one would fail on the same file.
                return builtFor;
            }
        }
    }
}
