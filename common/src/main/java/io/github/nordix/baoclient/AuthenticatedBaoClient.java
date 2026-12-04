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
import java.nio.file.Files;
import java.nio.file.Paths;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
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
 * until they finish.
 * <p>
 * Option names and defaults are the same as for the vault provider. In addition, auth-method can be token,
 * which takes the token from the token option.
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
     * @param option       Returns null for an unset option.
     * @param optionPrefix Command line option prefix for error messages, such as "--spi-keys--secrets-provider--".
     * @throws IllegalArgumentException if an option is missing or invalid.
     */
    public static AuthenticatedBaoClient fromOptions(Function<String, String> option, String optionPrefix) {
        return fromOptions(option, optionPrefix, Clock.systemUTC());
    }

    static AuthenticatedBaoClient fromOptions(Function<String, String> option, String optionPrefix, Clock clock) {
        String address = option.apply("address");
        if (address == null || address.isBlank()) {
            throw new IllegalArgumentException(optionPrefix + "address must be provided");
        }
        URI uri = URI.create(address);
        String caCertificateFile = option.apply("ca-certificate-file");
        Duration connectTimeout = Duration.ofSeconds(intOption(option, optionPrefix, "connect-timeout-seconds", 3));
        Duration requestTimeout = Duration.ofSeconds(intOption(option, optionPrefix, "request-timeout-seconds", 10));
        String authMethod = valueOr(option.apply("auth-method"), AUTH_KUBERNETES);
        String serviceAccountFile = valueOr(option.apply("service-account-file"), DEFAULT_SERVICE_ACCOUNT_FILE);
        String role = option.apply("role");
        String token = option.apply("token");

        switch (authMethod) {
            case AUTH_KUBERNETES:
                if (role == null || role.isBlank()) {
                    throw new IllegalArgumentException(optionPrefix + "role must be provided for auth-method "
                            + AUTH_KUBERNETES);
                }
                break;
            case AUTH_TOKEN:
                if (token == null || token.isBlank()) {
                    throw new IllegalArgumentException(optionPrefix + "token must be provided for auth-method "
                            + AUTH_TOKEN);
                }
                break;
            default:
                throw new IllegalArgumentException(optionPrefix + "auth-method must be " + AUTH_KUBERNETES + " or "
                        + AUTH_TOKEN + ", got '" + authMethod + "'");
        }
        if (caCertificateFile != null && !Files.isReadable(Paths.get(caCertificateFile))) {
            throw new IllegalArgumentException(optionPrefix + "ca-certificate-file does not exist or is not readable: "
                    + caCertificateFile);
        }
        if ("https".equalsIgnoreCase(uri.getScheme()) && caCertificateFile == null) {
            logger.warnf("%sca-certificate-file is not provided for HTTPS connection, using the JVM trust store",
                    optionPrefix);
        }

        Supplier<BaoClient> factory = () -> {
            BaoClient client = new BaoClient(uri).withConnectTimeout(connectTimeout).withRequestTimeout(requestTimeout);
            if (caCertificateFile != null) {
                client.withCaCertificateFile(caCertificateFile);
            }
            return client;
        };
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

    private static int intOption(Function<String, String> option, String optionPrefix, String name, int defaultValue) {
        String value = option.apply(name);
        if (value == null) {
            return defaultValue;
        }
        try {
            return Integer.parseInt(value.trim());
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException(optionPrefix + name + " must be an integer, got '" + value + "'", e);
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
}
