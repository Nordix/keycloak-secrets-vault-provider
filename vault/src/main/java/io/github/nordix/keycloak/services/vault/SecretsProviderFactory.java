/**
 * Copyright (c) 2025 OpenInfra Foundation Europe and others.
 *
 * All rights reserved. This program and the accompanying materials
 * are made available under the terms of the Apache License, Version 2.0
 * which accompanies this distribution, and is available at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
package io.github.nordix.keycloak.services.vault;

import org.jboss.logging.Logger;
import org.keycloak.Config.Scope;
import org.keycloak.models.KeycloakSession;
import org.keycloak.vault.VaultProvider;
import org.keycloak.vault.VaultProviderFactory;

import io.github.nordix.baoclient.AuthenticatedBaoClient;
import io.github.nordix.baoclient.BaoPaths;
import io.github.nordix.baoclient.InvalidOptionException;

public class SecretsProviderFactory implements VaultProviderFactory {

    private static final String PROVIDER_ID = "secrets-provider";
    private static final String CMD_LINE_OPTION_PREFIX = "--spi-vault--secrets-provider--";
    private static Logger logger = Logger.getLogger(SecretsProviderFactory.class);

    private AuthenticatedBaoClient client;
    private String kvMount;
    private String kvPathPrefix;
    private String cacheName;

    @Override
    public void init(Scope scopedConfig) {
        try {
            client = AuthenticatedBaoClient.fromOptions(scopedConfig::get);
        } catch (InvalidOptionException e) {
            throw new IllegalArgumentException(CMD_LINE_OPTION_PREFIX + e.option() + " " + e.problem(), e);
        }
        kvMount = scopedConfig.get("kv-mount", "secret");
        kvPathPrefix = scopedConfig.get("kv-path-prefix", "keycloak/%realm%");
        cacheName = scopedConfig.get("cache-name");
        if (!"1".equals(scopedConfig.get("kv-version", "1"))) {
            throw new IllegalArgumentException(CMD_LINE_OPTION_PREFIX + "kv-version only '1' is supported");
        }
        try {
            BaoPaths.requirePath(kvMount, "kv-mount");
            BaoPaths.requirePathPrefixTemplate(kvPathPrefix, "kv-path-prefix");
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException(CMD_LINE_OPTION_PREFIX + e.getMessage(), e);
        }
        logger.debugv("Initializing secrets-provider with {0} kv-mount={1} kv-path-prefix={2} cache-name={3}",
                client.describe(), kvMount, kvPathPrefix, cacheName == null ? "<disabled>" : cacheName);
    }

    @Override
    public VaultProvider create(KeycloakSession session) {
        return new SecretsProvider(session.getContext().getRealm().getName(), client, kvMount, kvPathPrefix,
                cacheName, session);
    }

    @Override
    public void postInit(org.keycloak.models.KeycloakSessionFactory factory) {
        // Intentionally left empty.
    }

    @Override
    public void close() {
        // Intentionally left empty.
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

}
