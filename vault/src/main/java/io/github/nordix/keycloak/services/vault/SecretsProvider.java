/**
 * Copyright (c) 2025 OpenInfra Foundation Europe and others.
 *
 * All rights reserved. This program and the accompanying materials
 * are made available under the terms of the Apache License, Version 2.0
 * which accompanies this distribution, and is available at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
package io.github.nordix.keycloak.services.vault;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Map;
import java.util.Optional;

import org.jboss.logging.Logger;
import org.keycloak.vault.DefaultVaultRawSecret;
import org.keycloak.vault.VaultProvider;
import org.keycloak.vault.VaultRawSecret;

import org.keycloak.models.KeycloakSession;
import org.keycloak.connections.infinispan.InfinispanConnectionProvider;
import org.infinispan.Cache;

import io.github.nordix.baoclient.AuthenticatedBaoClient;
import io.github.nordix.baoclient.BaoPaths;

public class SecretsProvider implements VaultProvider {

    private static Logger logger = Logger.getLogger(SecretsProvider.class);

    /**
     * Regular expression for validating secret IDs.
     *
     */
    private static final String SECRET_ID_REGEX = "^[a-zA-Z0-9_.:-]+$";

    private final String realm;
    private final AuthenticatedBaoClient client;
    private final String kvMount;
    private final String kvPathPrefix;
    private final Cache<String, String> secretsCache;

    public SecretsProvider(String realm, AuthenticatedBaoClient client, String kvMount, String kvPathPrefix,
            String cacheName, KeycloakSession session) {
        logger.debugv("Initializing SecretsProvider for realm {0}", realm);
        this.realm = realm;
        this.client = client;
        this.kvMount = kvMount;
        this.kvPathPrefix = kvPathPrefix;

        // Get the Infinispan cache for client secrets.
        if (cacheName != null && !cacheName.isEmpty()) {
            this.secretsCache = session.getProvider(InfinispanConnectionProvider.class).getCache(cacheName);
        } else {
            this.secretsCache = null;
        }
    }

    @Override
    public VaultRawSecret obtainSecret(String vaultSecretId) {
        try {
            return obtainSecretInternal(vaultSecretId);
        } catch (Exception e) {
            logger.errorv("Failed to obtain secret for vaultSecretId: {0} from realm: {1}", vaultSecretId, realm, e);
            throw new RuntimeException("Failed to obtain secret", e);
        }
    }

    /**
     * Retrieves a secret value from OpenBao/HashiCorp Vault KV secrets engine using the provided secret identifier.
     * <p>
     * The {@code vaultSecretId} parameter should follow the syntax:
     *
     * <pre>
     *   [path/to/secret]:[field]
     * </pre>
     *
     * If the field is not specified, it defaults to {@code secret}.
     * The prefix for the path is derived from the configuration's K/V path prefix, which is also replaced
     * with the current realm.
     *
     * If caching is enabled, the secret value may be retrieved from Keycloak's Infinispan cache instead of
     * fetching it from KV secrets engine.
     * The cache key is the full path to the KV secrets engine and the value is the secret itself.
     *
     * @param vaultSecretId the identifier of the secret in the format
     *                      {@code [path/to/secret]:[field]}, with optional
     *                      {@code %realm%} token
     * @return a {@link VaultRawSecret} containing the secret value as a byte buffer
     * @throws IOException              if an I/O error occurs during Vault
     *                                  communication
     * @throws IllegalArgumentException if the configured KV version is unsupported
     * @throws RuntimeException         if the secret value is empty or cannot be
     *                                  retrieved
     */
    @SuppressWarnings("java:S3824") // Suppress sonarqube warning for replacing Map.get() with Map.computeIfAbsent()
    private VaultRawSecret obtainSecretInternal(String vaultSecretId) throws IOException {
        validateSecretIdFormat(vaultSecretId);

        // Checked per lookup, not in the constructor: background jobs such as LDAP sync reach this with realm
        // names that Keycloak rejects in request URLs, such as "..".
        final String pathPrefix = BaoPaths.realmPathPrefix(kvPathPrefix, realm);
        final String pathSuffix = vaultSecretId;
        final String fieldName;
        final String fullPath;

        int separatorIndex = pathSuffix.lastIndexOf(':');
        if (separatorIndex > 0) {
            fullPath = pathPrefix + "/" + pathSuffix.substring(0, separatorIndex);
            fieldName = pathSuffix.substring(separatorIndex + 1);
        } else {
            fullPath = pathPrefix + "/" + pathSuffix;
            fieldName = "secret";
        }

        // The Infinispan cache key is combination of fullPath and fieldName to support multiple fields.
        final String cacheKey = fullPath + ":" + fieldName;

        logger.debugv("vaultSecretId={0} resolved to path={1} field={2} {3}", vaultSecretId, fullPath, fieldName,
                secretsCache != null ? "using cache" : "not using cache");

        String secretValue;
        if (secretsCache != null) {
            // Note: this cache-population approach has a race condition:
            //
            // 1. Keycloak A checks the cache -> miss; fetches the secret from the server
            // 2. Keycloak B checks the cache -> miss; also fetches the secret from the server
            // 3. Keycloak A writes the secret into the cache
            // 4. Keycloak B writes the secret into the cache
            //
            // The extra fetch performed by B is wasteful but acceptable here. The cache will end up
            // containing the most recently stored value, which is fine for our use case.
            //
            // We could consider using secretsCache.computeIfAbsent(...) to avoid duplicate fetches.
            // However, that may cause the fetch function to be executed by Infinispan on another node (?)
            // This class, nor the attributes are not serializable which is required by computeIfAbsent().
            // If making them serializable, it might have risks when software is updated and nodes run
            // different versions of the class?
            //
            // For having well understood behavior, just we use simple get/put intead.
            secretValue = secretsCache.get(cacheKey);
            if (secretValue == null) {
                secretValue = fetchSecretFromServer(fullPath, fieldName);
                logger.debugv("Caching secret (key: {0})", cacheKey);
                secretsCache.put(cacheKey, secretValue);
            } else {
                logger.debugv("Secret cache hit (key: {0})", cacheKey);
            }
        } else {
            secretValue = fetchSecretFromServer(fullPath, fieldName);
        }

        if (secretValue == null || secretValue.isEmpty()) {
            logger.errorv("Secret value for path {0} and field {1} is empty", fullPath, fieldName);
            throw new RuntimeException("Secret value is empty");
        }

        return DefaultVaultRawSecret.forBuffer(Optional.of(ByteBuffer.wrap(secretValue.getBytes())));
    }

    private String fetchSecretFromServer(String fullPath, String fieldName) {
        Map<String, String> secretValues = client.call(c -> c.kv1Get(kvMount, fullPath));
        return secretValues.get(fieldName);
    }

    @Override
    public void close() {
        // Intentionally left empty.
    }

    private void validateSecretIdFormat(String id) {
        if (!id.matches(SECRET_ID_REGEX)) {
            logger.warnv("Invalid secret ID: {0}. Must match regex {1}", id, SECRET_ID_REGEX);
            throw new RuntimeException("Invalid secret ID format. Must match regex " + SECRET_ID_REGEX);
        }
    }

}
