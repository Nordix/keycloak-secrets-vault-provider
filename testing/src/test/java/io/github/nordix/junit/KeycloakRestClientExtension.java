/**
 * Copyright (c) 2025 OpenInfra Foundation Europe and others.
 *
 * All rights reserved. This program and the accompanying materials
 * are made available under the terms of the Apache License, Version 2.0
 * which accompanies this distribution, and is available at
 * http://www.apache.org/licenses/LICENSE-2.0
 */

package io.github.nordix.junit;

import java.net.URI;
import java.net.http.HttpResponse;
import java.time.Duration;

import org.jboss.logging.Logger;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.extension.BeforeEachCallback;
import org.junit.jupiter.api.extension.ExtensionContext;
import org.keycloak.representations.idm.RealmRepresentation;

import com.fasterxml.jackson.databind.JsonNode;

import io.github.nordix.baoclient.RestClient;

public class KeycloakRestClientExtension extends RestClient implements BeforeEachCallback {

    private static Logger logger = Logger.getLogger(KeycloakRestClientExtension.class);

    private static final String CLIENT_ID = "admin-cli";
    private static final String DEFAULT_USERNAME = "admin";
    private static final String DEFAULT_PASSWORD = "admin";
    private static final String GRANT_TYPE = "password";
    private final String realm;
    private final String username;
    private final String password;

    /**
     * Create a Keycloak ADMIN REST client with the specified base URL and default
     * admin credentials.
     *
     * @param baseUrl the base URL of the Keycloak server
     */
    public KeycloakRestClientExtension(String baseUrl) {
        this(baseUrl, "master", DEFAULT_USERNAME, DEFAULT_PASSWORD);
    }

    /**
     * Create a Keycloak ADMIN REST client with given base URL and credentials.
     *
     * @param baseUrl  the base URL of the Keycloak server
     * @param username the username to use for authentication
     * @param password the password to use for authentication
     */
    public KeycloakRestClientExtension(String baseUrl, String realm, String username, String password) {
        super(URI.create(baseUrl));
        this.realm = realm;
        this.username = username;
        this.password = password;
    }

    /**
     * Login to Keycloak and set the Authorization header for subsequent requests.
     *
     * @return the KeycloakRestClientExtension instance
     */
    public KeycloakRestClientExtension login() {
        try {
            String body = "client_id=" + CLIENT_ID + "&username=" + username + "&password=" + password + "&grant_type="
                    + GRANT_TYPE;
            HttpResponse<JsonNode> resp = withHeader("Content-Type", "application/x-www-form-urlencoded")
                    .sendRequest("/realms/" + realm + "/protocol/openid-connect/token", "POST", body);
            if (RestClient.isErrorResponse(resp)) {
                throw new RuntimeException("Failed to get token: " + resp.body());
            }
            this.removeAllHeaders();
            String token = resp.body().get("access_token").asText();
            withHeader("Authorization", "Bearer " + token);
        } catch (Exception e) {
            throw new RuntimeException("Failed to get token", e);
        }
        return this;
    }

    public void waitForReady() {
        Wait.until("Keycloak at " + getBaseUrl() + " ready", Duration.ofMinutes(2),
                () -> isSuccessfulResponse(super.sendRequest("/realms/master", "GET", (String) null)));
    }

    public void createRealm(RealmRepresentation realm) {
        logger.infov("Creating realm: {0}", realm.getRealm());
        HttpResponse<JsonNode> resp = sendRequest("/admin/realms", "POST", Json.toJson(realm));
        Assertions.assertEquals(201, resp.statusCode(),
                "Failed to create realm: " + realm.getRealm() + " " + resp.body());
    }

    /** Deleting only the realm would leave its secrets in OpenBao. */
    public void deleteAllSecrets(String realmName) {
        HttpResponse<JsonNode> listResp = sendRequest("/admin/realms/" + realmName + "/secrets-manager", "GET");
        Assertions.assertEquals(200, listResp.statusCode(), "Failed to list secrets: " + listResp.body());
        JsonNode ids = listResp.body().get("secret_ids");
        if (ids == null) {
            return;
        }
        for (JsonNode id : ids) {
            HttpResponse<JsonNode> resp = sendRequest(
                    "/admin/realms/" + realmName + "/secrets-manager/" + id.asText(), "DELETE");
            Assertions.assertEquals(204, resp.statusCode(), "Failed to delete secret: " + id);
        }
    }

    /**
     * Delete a realm.
     *
     * @param realmName the name of the realm to delete
     */
    public void deleteRealm(String realmName) {
        logger.infov("Deleting realm: {0}", realmName);
        HttpResponse<JsonNode> resp = sendRequest("/admin/realms/" + realmName, "DELETE");
        Assertions.assertTrue(RestClient.isSuccessfulResponse(resp),
                "Failed to delete realm: " + realmName + " " + resp.body());
    }

    public void beforeEach(ExtensionContext context) throws Exception {
        waitForReady();
        login();
    }

    /**
     * Override sendRequest to handle 401 Unauthorized by retrying login once.
     */
    @Override
    public HttpResponse<JsonNode> sendRequest(String endpoint, String method, String body) {
        HttpResponse<JsonNode> response = super.sendRequest(endpoint, method, body);
        if (response.statusCode() == 401) {
            logger.infov("Received 401 Unauthorized, retrying login and request...");
            login();
            response = super.sendRequest(endpoint, method, body);
        }
        return response;
    }

}
