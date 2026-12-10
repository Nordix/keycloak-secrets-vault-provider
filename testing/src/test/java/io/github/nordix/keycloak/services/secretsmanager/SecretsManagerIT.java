/**
 * Copyright (c) 2025 OpenInfra Foundation Europe and others.
 *
 * All rights reserved. This program and the accompanying materials
 * are made available under the terms of the Apache License, Version 2.0
 * which accompanies this distribution, and is available at
 * http://www.apache.org/licenses/LICENSE-2.0
 */

package io.github.nordix.keycloak.services.secretsmanager;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

import org.jboss.logging.Logger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.keycloak.representations.idm.ClientRepresentation;
import org.keycloak.representations.idm.CredentialRepresentation;
import org.keycloak.representations.idm.RealmRepresentation;
import org.keycloak.representations.idm.UserRepresentation;

import com.fasterxml.jackson.databind.JsonNode;

import io.github.nordix.baoclient.RestClient;
import io.github.nordix.junit.Json;
import io.github.nordix.junit.KeycloakRestClientExtension;
import io.github.nordix.junit.LoggingExtension;
import io.github.nordix.junit.ManagedRealm;
import io.github.nordix.junit.Metrics;

@ExtendWith(LoggingExtension.class)
class SecretsManagerIT {

    private static Logger logger = Logger.getLogger(SecretsManagerIT.class);

    private static final String KEYCLOAK_BASE_URL = "http://127.0.0.127:8080";
    private static final String OPENBAO_BASE_URL = "http://127.0.0.127:8200";
    private static final String OPENBAO_METRICS_URL = OPENBAO_BASE_URL + "/v1/sys/metrics?format=prometheus";

    @RegisterExtension
    private static final KeycloakRestClientExtension keycloakAdminClient = new KeycloakRestClientExtension(
            KEYCLOAK_BASE_URL);

    private static final String REALM = "secrets-manager-test-realm";
    private static final String API_PATH = "/admin/realms/" + REALM + "/secrets-manager";

    @RegisterExtension
    private static final ManagedRealm realm = new ManagedRealm(keycloakAdminClient, () -> realmConfig(REALM));

    @AfterEach
    void deleteSecrets() {
        keycloakAdminClient.deleteAllSecrets(REALM);
    }

    private static RealmRepresentation realmConfig(String name, UserRepresentation... users) {
        RealmRepresentation rep = new RealmRepresentation();
        rep.setRealm(name);
        rep.setEnabled(true);
        rep.setUsers(List.of(users));
        return rep;
    }

    private static UserRepresentation user(String username, String password) {
        CredentialRepresentation credential = new CredentialRepresentation();
        credential.setType(CredentialRepresentation.PASSWORD);
        credential.setValue(password);
        credential.setTemporary(false);
        UserRepresentation user = new UserRepresentation();
        user.setUsername(username);
        user.setEmail(username + "@example.com");
        user.setFirstName("First");
        user.setLastName("Last");
        user.setEnabled(true);
        user.setCredentials(List.of(credential));
        return user;
    }

    private void createExtraRealm(RealmRepresentation rep) {
        keycloakAdminClient.createRealm(rep);
        realm.cleanup(() -> {
            keycloakAdminClient.deleteAllSecrets(rep.getRealm());
            keycloakAdminClient.deleteRealm(rep.getRealm());
        });
    }

    @Test
    void testCreateWithValueAndReadSecret() {
        String secretId = "test-secret-1";
        String vaultId = "${vault.test-secret-1}";
        String secretValue = "my-secret-value-1";

        Metrics metrics = new Metrics(OPENBAO_METRICS_URL);

        // Create secret with given secret value.
        HttpResponse<JsonNode> createResp = keycloakAdminClient
                .sendRequest(API_PATH + "/" + secretId, "PUT", Map.of("secret", secretValue));

        Assertions.assertTrue(RestClient.isSuccessfulResponse(createResp), "Failed to create secret: " + createResp.body());
        Assertions.assertEquals(secretId, createResp.body().get("id").asText());
        Assertions.assertEquals(secretValue, createResp.body().get("secret").asText());

        // Read secret.
        HttpResponse<JsonNode> getResp = keycloakAdminClient
                .sendRequest(API_PATH + "/" + secretId, "GET");

        Assertions.assertTrue(RestClient.isSuccessfulResponse(getResp), "Failed to read secret: " + getResp.body());
        Assertions.assertEquals(secretId, getResp.body().get("id").asText());
        Assertions.assertEquals(secretValue, getResp.body().get("secret").asText());
        Assertions.assertEquals(vaultId, getResp.body().get("vault_id").asText());

        metrics.assertCounterIncrementedBy("vault_route_create_secret__count", 1);
        metrics.assertCounterIncrementedBy("vault_route_read_secret__count", 1);
    }

    @Test
    void testCreateWithRandomValue() {
        // Create secret with random value by submitting empty body.
        String secretId1 = "test-secret-random1";
        String vaultId1 = "${vault.test-secret-random1}";

        Metrics metrics = new Metrics(OPENBAO_METRICS_URL);

        HttpResponse<JsonNode> createResp1 = keycloakAdminClient
                .sendRequest(API_PATH + "/" + secretId1, "PUT");

        Assertions.assertTrue(RestClient.isSuccessfulResponse(createResp1), "Failed to create secret: " + createResp1.body());
        Assertions.assertTrue(createResp1.body().has("id"));
        Assertions.assertEquals(vaultId1, createResp1.body().get("vault_id").asText());
        Assertions.assertTrue(createResp1.body().has("secret"));
        Assertions.assertNotNull(createResp1.body().get("secret").asText());
        Assertions.assertEquals(60, createResp1.body().get("secret").asText().length());
        Assertions.assertTrue(containsOnlyCharactersFrom(createResp1.body().get("secret").asText(),
                SecretsManagerResource.SECRET_CHARS));
        Assertions.assertEquals(secretId1, createResp1.body().get("id").asText());

        // Create secret with random value by submitting empty JSON document.
        String secretId2 = "test-secret-random2";
        String vaultId2 = "${vault.test-secret-random2}";

        HttpResponse<JsonNode> createResp2 = keycloakAdminClient
                .sendRequest(API_PATH + "/" + secretId2, "PUT", "{}");

        Assertions.assertTrue(RestClient.isSuccessfulResponse(createResp2), "Failed to create secret: " + createResp2.body());
        Assertions.assertTrue(createResp2.body().has("id"));
        Assertions.assertEquals(vaultId2, createResp2.body().get("vault_id").asText());
        Assertions.assertTrue(createResp2.body().has("secret"));
        Assertions.assertNotNull(createResp2.body().get("secret").asText());
        Assertions.assertEquals(60, createResp2.body().get("secret").asText().length());
        Assertions.assertTrue(containsOnlyCharactersFrom(createResp2.body().get("secret").asText(),
                SecretsManagerResource.SECRET_CHARS));
        Assertions.assertEquals(secretId2, createResp2.body().get("id").asText());

        metrics.assertCounterIncrementedBy("vault_route_create_secret__count", 2);
    }

    @Test
    void testUpdateSecretWithValue() {
        String secretId = "test-secret-update";
        String initialValue = "init-value";
        String updatedValue = "updated-value";

        Metrics metrics = new Metrics(OPENBAO_METRICS_URL);

        // Create secret.
        HttpResponse<JsonNode> createResp = keycloakAdminClient.sendRequest(API_PATH + "/" + secretId, "PUT",
                Map.of("secret", initialValue));

        Assertions.assertTrue(RestClient.isSuccessfulResponse(createResp), "Failed to create secret: " + createResp.body());

        // Update secret.
        HttpResponse<JsonNode> updateResp = keycloakAdminClient
                .sendRequest(API_PATH + "/" + secretId, "PUT", Map.of("secret", updatedValue));

        Assertions.assertTrue(RestClient.isSuccessfulResponse(updateResp), "Failed to update secret: " + updateResp.body());
        Assertions.assertEquals(secretId, updateResp.body().get("id").asText());
        Assertions.assertEquals(updatedValue, updateResp.body().get("secret").asText());

        // Read secret.
        HttpResponse<JsonNode> getResp = keycloakAdminClient
                .sendRequest(API_PATH + "/" + secretId, "GET");

        Assertions.assertTrue(RestClient.isSuccessfulResponse(getResp), "Failed to read secret: " + getResp.body());
        Assertions.assertEquals(updatedValue, getResp.body().get("secret").asText());

        metrics.assertCounterIncrementedBy("vault_route_create_secret__count", 1);
        metrics.assertCounterIncrementedBy("vault_route_update_secret__count", 1);
    }

    @Test
    void testUpdateSecretWithRandomValue() {
        String secretId = "test-secret-random-update";

        Metrics metrics = new Metrics(OPENBAO_METRICS_URL);

        // Create secret.
        HttpResponse<JsonNode> createResp = keycloakAdminClient.sendRequest(API_PATH + "/" + secretId, "PUT");

        Assertions.assertEquals(200, createResp.statusCode());

        String initialRandomValue = createResp.body().get("secret").asText();
        Assertions.assertEquals(60, initialRandomValue.length());
        Assertions.assertTrue(
                containsOnlyCharactersFrom(initialRandomValue, SecretsManagerResource.SECRET_CHARS));

        // Update secret.
        HttpResponse<JsonNode> updateResp = keycloakAdminClient
                .sendRequest(API_PATH + "/" + secretId, "PUT");

        Assertions.assertTrue(RestClient.isSuccessfulResponse(updateResp), "Failed to update secret: " + updateResp.body());

        String newRandomValue = updateResp.body().get("secret").asText();

        // Verify that the updated value is not the same as the initial value.
        Assertions.assertNotEquals(initialRandomValue, newRandomValue);
        Assertions.assertEquals(60, newRandomValue.length());
        Assertions
                .assertTrue(containsOnlyCharactersFrom(newRandomValue, SecretsManagerResource.SECRET_CHARS));

        metrics.assertCounterIncrementedBy("vault_route_create_secret__count", 1);
        metrics.assertCounterIncrementedBy("vault_route_update_secret__count", 1);
    }

    @Test
    void testRandomSecretCustomLength() {

        // Set number of characters for random secret generation.

        String secretId1 = "test-secret-random-custom-length";
        int customLength = 100;

        HttpResponse<JsonNode> createResp = keycloakAdminClient
                .sendRequest(API_PATH + "/" + secretId1 + "?length=" + customLength, "PUT");

        Assertions.assertTrue(RestClient.isSuccessfulResponse(createResp),
                "Failed to create secret: " + createResp.body());
        String randomValue = createResp.body().get("secret").asText();
        Assertions.assertEquals(customLength, randomValue.length());

        // Set custom character set for random secret generation.

        String secretId2 = "test-secret-random-custom-charset";

        // Uppercase
        createResp = keycloakAdminClient
                .sendRequest(API_PATH + "/" + secretId2 + "?charset=" + "upper", "PUT");

        Assertions.assertTrue(RestClient.isSuccessfulResponse(createResp),
                "Failed to create secret: " + createResp.body());
        randomValue = createResp.body().get("secret").asText();
        Assertions.assertTrue(
                containsOnlyCharactersFrom(randomValue, SecretsManagerResource.SECRET_CHAR_CLASS_UPPER));

        // Lowercase
        createResp = keycloakAdminClient
                .sendRequest(API_PATH + "/" + secretId2 + "?charset=" + "lower", "PUT");

        Assertions.assertTrue(RestClient.isSuccessfulResponse(createResp),
                "Failed to create secret: " + createResp.body());
        randomValue = createResp.body().get("secret").asText();
        Assertions.assertTrue(
                containsOnlyCharactersFrom(randomValue, SecretsManagerResource.SECRET_CHAR_CLASS_LOWER));

        // Digit
        createResp = keycloakAdminClient
                .sendRequest(API_PATH + "/" + secretId2 + "?charset=" + "digit", "PUT");
        Assertions.assertTrue(RestClient.isSuccessfulResponse(createResp),
                "Failed to create secret: " + createResp.body());
        randomValue = createResp.body().get("secret").asText();
        Assertions.assertTrue(
                containsOnlyCharactersFrom(randomValue, SecretsManagerResource.SECRET_CHAR_CLASS_DIGIT));

        // Special
        createResp = keycloakAdminClient
                .sendRequest(API_PATH + "/" + secretId2 + "?charset=" + "special", "PUT");
        Assertions.assertTrue(RestClient.isSuccessfulResponse(createResp),
                "Failed to create secret: " + createResp.body());
        randomValue = createResp.body().get("secret").asText();
        Assertions.assertTrue(
                containsOnlyCharactersFrom(randomValue, SecretsManagerResource.SECRET_CHAR_CLASS_SPECIAL));

        // Combination: upper, lower, digit
        createResp = keycloakAdminClient
                .sendRequest(API_PATH + "/" + secretId2 + "?charset=" + "upper,lower,digit", "PUT");
        Assertions.assertTrue(RestClient.isSuccessfulResponse(createResp),
                "Failed to create secret: " + createResp.body());
        randomValue = createResp.body().get("secret").asText();
        Assertions.assertTrue(containsOnlyCharactersFrom(randomValue,
                SecretsManagerResource.SECRET_CHAR_CLASS_UPPER,
                SecretsManagerResource.SECRET_CHAR_CLASS_LOWER,
                SecretsManagerResource.SECRET_CHAR_CLASS_DIGIT));


        // Set both custom length and character set for random secret generation.

        String secretId3 = "test-secret-random-custom-length-charset";
        int customLength3 = 150;

        createResp = keycloakAdminClient
                .sendRequest(API_PATH + "/" + secretId3 + "?length=" + customLength3 + "&charset=" + "lower,digit",
                        "PUT");
        Assertions.assertTrue(RestClient.isSuccessfulResponse(createResp),
                "Failed to create secret: " + createResp.body());
        randomValue = createResp.body().get("secret").asText();
        Assertions.assertEquals(customLength3, randomValue.length());
        Assertions.assertTrue(containsOnlyCharactersFrom(randomValue,
                SecretsManagerResource.SECRET_CHAR_CLASS_LOWER,
                SecretsManagerResource.SECRET_CHAR_CLASS_DIGIT));
    }

    @Test
    void testRandomSecretExcessiveLength() {
        String secretId = "test-secret-random-excessive-length";
        int excessiveLength = 5000;

        HttpResponse<JsonNode> createResp = keycloakAdminClient
                .sendRequest(API_PATH + "/" + secretId + "?length=" + excessiveLength, "PUT");

        Assertions.assertEquals(400, createResp.statusCode(),
                "Creating secret with excessive length should fail with 400 Bad Request");
    }

    @Test
    void testRandomSecretInvalidCharset() {
        String secretId = "test-secret-random-invalid-charset";

        HttpResponse<JsonNode> createResp = keycloakAdminClient
                .sendRequest(API_PATH + "/" + secretId + "?charset=" + "upper,unknown", "PUT");

        Assertions.assertEquals(400, createResp.statusCode(),
                "Creating secret with invalid charset should fail with 400 Bad Request");
    }

    @Test
    void testDeleteSecret() {
        String secretId = "test-secret-deleted";
        String secretValue = "to-be-deleted";

        Metrics metrics = new Metrics(OPENBAO_METRICS_URL);

        // Create secret.
        keycloakAdminClient
                .sendRequest(API_PATH + "/" + secretId, "PUT", Map.of("secret", secretValue));

        // Delete secret.
        HttpResponse<JsonNode> deleteResp = keycloakAdminClient
                .sendRequest(API_PATH + "/" + secretId, "DELETE");

        Assertions.assertTrue(RestClient.isSuccessfulResponse(deleteResp), "Failed to delete secret: " + deleteResp.body());

        // Try to get deleted secret.
        HttpResponse<JsonNode> getResp = keycloakAdminClient
                .sendRequest(API_PATH + "/" + secretId, "GET");

        Assertions.assertEquals(404, getResp.statusCode());

        metrics.assertCounterIncrementedBy("vault_route_delete_secret__count", 1);

    }

    @Test
    void testListSecrets() {
        String secretId1 = "test-secret-list-1";
        String secretId2 = "test-secret-list-2";

        // Create secrets.
        keycloakAdminClient
                .sendRequest(API_PATH + "/" + secretId1, "PUT", Map.of("secret", "val1"));
        keycloakAdminClient
                .sendRequest(API_PATH + "/" + secretId2, "PUT", Map.of("secret", "val2"));

        Metrics metrics = new Metrics(OPENBAO_METRICS_URL);

        // List secrets.
        HttpResponse<JsonNode> listResp = keycloakAdminClient
                .sendRequest(API_PATH, "GET");

        Assertions.assertTrue(RestClient.isSuccessfulResponse(listResp), "Failed to list secrets: " + listResp.body());
        JsonNode idsNode = listResp.body().get("secret_ids");
        Assertions.assertTrue(idsNode.isArray());
        List<String> ids = new java.util.ArrayList<>();
        idsNode.forEach(n -> ids.add(n.asText()));
        Assertions.assertTrue(ids.contains(secretId1));
        Assertions.assertTrue(ids.contains(secretId2));

        metrics.assertCounterIncrementedBy("vault_route_list_secret__count", 1);
    }

    @Test
    void testSecretNotFound() {
        String nonExistentId = "non-existent-secret";

        // Try to get non-existent secret.
        HttpResponse<JsonNode> getResp = keycloakAdminClient
                .sendRequest(API_PATH + "/" + nonExistentId, "GET");

        Assertions.assertEquals(404, getResp.statusCode());

        // Try to delete non-existent secret.
        // Since DELETE is idempotent, deleting a non-existent secret should still return 204 No Content.
        HttpResponse<JsonNode> deleteResp = keycloakAdminClient
                .sendRequest(API_PATH + "/" + nonExistentId, "DELETE");
        Assertions.assertEquals(204, deleteResp.statusCode());
    }

    @Test
    void testInvalidSecretId() {
        String invalidSecretId = "not%20a%20valid%20id";

        // Put with invalid ID.
        HttpResponse<JsonNode> putResp = keycloakAdminClient
                .sendRequest(API_PATH + "/" + invalidSecretId, "PUT");
        Assertions.assertEquals(400, putResp.statusCode());

        // Delete with invalid ID.
        HttpResponse<JsonNode> deleteResp = keycloakAdminClient
                .sendRequest(API_PATH + "/" + invalidSecretId, "DELETE");
        Assertions.assertEquals(400, deleteResp.statusCode());

        // Get with invalid ID.
        HttpResponse<JsonNode> getResp = keycloakAdminClient
                .sendRequest(API_PATH + "/" + invalidSecretId, "GET");
        Assertions.assertEquals(400, getResp.statusCode());
    }

    @Test
    void testInvalidMethods() {
        HttpResponse<JsonNode> postResp = keycloakAdminClient
                .sendRequest(API_PATH + "/invalid-create-with-post", "POST", Map.of("secret", "value"));
        Assertions.assertEquals(405, postResp.statusCode(), "POST should not be allowed");

        HttpResponse<JsonNode> patchResp = keycloakAdminClient
                .sendRequest(API_PATH + "/invalid-update-with-patch", "PATCH",
                        Map.of("secret", "value"));
        Assertions.assertEquals(405, patchResp.statusCode(), "PATCH should not be allowed");
    }

    @Test
    void testUnauthorizedAccess() {
        createExtraRealm(realmConfig("unauthorized", user("not-admin", "password")));

        KeycloakRestClientExtension client = new KeycloakRestClientExtension(KEYCLOAK_BASE_URL, "unauthorized",
                "not-admin", "password").login();

        Metrics metrics = new Metrics(OPENBAO_METRICS_URL);

        HttpResponse<JsonNode> createResp = client
                .sendRequest("/admin/realms/unauthorized/secrets-manager/my-secret", "PUT",
                        Map.of("secret", "value"));
        Assertions.assertEquals(403, createResp.statusCode());

        HttpResponse<JsonNode> getResp = client
                .sendRequest("/admin/realms/unauthorized/secrets-manager/my-secret", "GET");
        Assertions.assertEquals(403, getResp.statusCode());

        HttpResponse<JsonNode> deleteResp = client
                .sendRequest("/admin/realms/unauthorized/secrets-manager/my-secret", "DELETE");
        Assertions.assertEquals(403, deleteResp.statusCode());

        HttpResponse<JsonNode> listResp = client
                .sendRequest("/admin/realms/unauthorized/secrets-manager", "GET");
        Assertions.assertEquals(403, listResp.statusCode());

        // Check that no requests were made to OpenBao.
        metrics.assertCounterIncrementedBy("vault_route_create_secret__count", 0);
        metrics.assertCounterIncrementedBy("vault_route_update_secret__count", 0);
        metrics.assertCounterIncrementedBy("vault_route_read_secret__count", 0);
        metrics.assertCounterIncrementedBy("vault_route_list_secret__count", 0);
        metrics.assertCounterIncrementedBy("vault_route_delete_secret__count", 0);
    }

    @Test
    void testUnauthorizedRealmAdmin() {
        String secretValue1 = "secret value from realm 1";
        String secretValue2 = "secret value from realm 2";

        UserRepresentation realm1Admin = user("realm1-admin", "password");
        realm1Admin.setClientRoles(Map.of("realm-management", List.of("manage-realm")));
        createExtraRealm(realmConfig("realm1", realm1Admin));
        createExtraRealm(realmConfig("realm2"));

        keycloakAdminClient.sendRequest("/admin/realms/realm1/secrets-manager/my-secret", "PUT",
                Map.of("secret", secretValue1));
        keycloakAdminClient.sendRequest("/admin/realms/realm2/secrets-manager/my-secret", "PUT",
                Map.of("secret", secretValue2));

        KeycloakRestClientExtension realm1AdminClient = new KeycloakRestClientExtension(KEYCLOAK_BASE_URL, "realm1",
                "realm1-admin", "password").login();

        HttpResponse<JsonNode> getResp1 = realm1AdminClient
                .sendRequest("/admin/realms/realm1/secrets-manager/my-secret", "GET");
        Assertions.assertEquals(200, getResp1.statusCode());
        Assertions.assertEquals(secretValue1, getResp1.body().get("secret").asText());

        // manage-realm in realm1 does not grant access to the secrets of realm2.
        HttpResponse<JsonNode> getResp2 = realm1AdminClient
                .sendRequest("/admin/realms/realm2/secrets-manager/my-secret", "GET");
        logger.infov("body: {0}", getResp2.body());
        Assertions.assertEquals(403, getResp2.statusCode());
    }

    /**
     * OpenBao decodes %XX in the request path, so without the check the realm "vict%69m" would read and write the
     * secrets of realm "victim", through the secrets manager and through ${vault.x} references.
     */
    @Test
    void realmNameWithPercentCannotReachSecretsOfAnotherRealm() {
        String victimSecret = "secret value of victim";
        createExtraRealm(realmConfig("victim"));
        HttpResponse<JsonNode> storeResp = keycloakAdminClient.sendRequest("/admin/realms/victim/secrets-manager/db",
                "PUT", Map.of("secret", victimSecret));
        Assertions.assertEquals(200, storeResp.statusCode(), "Failed to store secret: " + storeResp.body());

        String attackerPath = "/admin/realms/vict%2569m";
        keycloakAdminClient.createRealm(realmConfig("vict%69m"));
        realm.cleanup(() -> keycloakAdminClient.deleteRealm("vict%2569m"));

        ClientRepresentation client = new ClientRepresentation();
        client.setClientId("attacker");
        client.setPublicClient(false);
        client.setServiceAccountsEnabled(true);
        client.setSecret("${vault.db}");
        HttpResponse<JsonNode> clientResp = keycloakAdminClient.sendRequest(attackerPath + "/clients", "POST",
                Json.toJson(client));
        Assertions.assertEquals(201, clientResp.statusCode(), "Failed to create client: " + clientResp.body());

        Metrics metrics = new Metrics(OPENBAO_METRICS_URL);

        Assertions.assertEquals(400,
                keycloakAdminClient.sendRequest(attackerPath + "/secrets-manager/db", "GET").statusCode());
        Assertions.assertEquals(400, keycloakAdminClient.sendRequest(attackerPath + "/secrets-manager/db", "PUT",
                Map.of("secret", "overwritten")).statusCode());
        Assertions.assertEquals(400,
                keycloakAdminClient.sendRequest(attackerPath + "/secrets-manager/db", "DELETE").statusCode());
        Assertions.assertEquals(400,
                keycloakAdminClient.sendRequest(attackerPath + "/secrets-manager", "GET").statusCode());

        RestClient tokenClient = new RestClient(URI.create(KEYCLOAK_BASE_URL))
                .withHeader("Content-Type", "application/x-www-form-urlencoded");
        HttpResponse<JsonNode> tokenResp = tokenClient.sendRequest("/realms/vict%2569m/protocol/openid-connect/token",
                "POST", "grant_type=client_credentials&client_id=attacker&client_secret="
                        + URLEncoder.encode(victimSecret, StandardCharsets.UTF_8));
        Assertions.assertEquals(400, tokenResp.statusCode(), "Token response: " + tokenResp.body());

        metrics.assertCounterIncrementedBy("vault_route_read_secret__count", 0);
        metrics.assertCounterIncrementedBy("vault_route_create_secret__count", 0);
        metrics.assertCounterIncrementedBy("vault_route_update_secret__count", 0);
        metrics.assertCounterIncrementedBy("vault_route_list_secret__count", 0);
        metrics.assertCounterIncrementedBy("vault_route_delete_secret__count", 0);

        HttpResponse<JsonNode> victimResp = keycloakAdminClient.sendRequest("/admin/realms/victim/secrets-manager/db",
                "GET");
        Assertions.assertEquals(victimSecret, victimResp.body().get("secret").asText());
    }

    private static boolean containsOnlyCharactersFrom(String password, String... charClasses) {
        StringBuilder allowedChars = new StringBuilder();
        for (String charClass : charClasses) {
            allowedChars.append(charClass);
        }
        String allowedCharsStr = allowedChars.toString();
        return password.chars().allMatch(c -> allowedCharsStr.indexOf(c) >= 0);
    }

}
