/**
 * Copyright (c) 2025 OpenInfra Foundation Europe and others.
 *
 * All rights reserved. This program and the accompanying materials
 * are made available under the terms of the Apache License, Version 2.0
 * which accompanies this distribution, and is available at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
package io.github.nordix.baoclient;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.StreamSupport;

import org.jboss.logging.Logger;

import com.fasterxml.jackson.databind.JsonNode;

public class BaoClient {

    private static Logger logger = Logger.getLogger(BaoClient.class);

    private static final String AUTH_URL_KUBERNETES = "/v1/auth/kubernetes/login";

    private RestClient httpClient;

    private long tokenLeaseSeconds = -1;

    public BaoClient(URI url) {
        this.httpClient = new RestClient(url);
    }

    /**
     * Sets the CA certificate file to be used by the HTTP client.
     *
     * @param caCertificateFile Path to the CA certificate file.
     * @return This BaoClient instance for method chaining.
     */
    public BaoClient withCaCertificateFile(String caCertificateFile) {
        httpClient.withCaCertificateFile(caCertificateFile);
        return this;
    }

    /**
     * Sets the connection (connect) timeout used by the underlying HTTP client.
     *
     * @param connectTimeout the connect timeout.
     * @return This BaoClient instance for method chaining.
     */
    public BaoClient withConnectTimeout(java.time.Duration connectTimeout) {
        httpClient.withConnectTimeout(connectTimeout);
        return this;
    }

    /**
     * Sets the per-request timeout used by the underlying HTTP client.
     *
     * @param requestTimeout the request timeout.
     * @return This BaoClient instance for method chaining.
     */
    public BaoClient withRequestTimeout(java.time.Duration requestTimeout) {
        httpClient.withRequestTimeout(requestTimeout);
        return this;
    }

    /** Uses a client shared with other BaoClients instead of building one per BaoClient. */
    public BaoClient withHttpClient(java.net.http.HttpClient client) {
        httpClient.withHttpClient(client);
        return this;
    }

    /**
     * Sets the authentication token to be used by the HTTP client.
     *
     * @param token The authentication token.
     * @return This BaoClient instance for method chaining.
     */
    public BaoClient withToken(String token) {
        httpClient.withHeader("X-Vault-Token", token);
        return this;
    }

    /**
     * Logs in to the Bao service using Kubernetes authentication.
     *
     * @param serviceAccountFile The path to the Kubernetes service account token
     *                           file.
     * @param role               The role to assume for the login.
     * @return This BaoClient instance for method chaining.
     * @throws IOException        if there is an error reading the service account
     *                            file or sending the request.
     * @throws BaoClientException if the login fails.
     */
    public BaoClient loginWithKubernetes(String serviceAccountFile, String role) throws IOException {
        logger.debugv("Attempting to log in using Kubernetes auth method, service account token and role {0}", role);

        String kubernetesSaToken = new String(Files.readAllBytes(Paths.get(serviceAccountFile)));
        if (kubernetesSaToken.isEmpty()) {
            logger.error("Service account token is empty or null.");
            throw new BaoClientException("Service account token is empty or null.");
        }

        logger.debug("Service account token successfully read.");

        Map<String, Object> payload = new HashMap<>();
        payload.put("role", role);
        payload.put("jwt", kubernetesSaToken);

        HttpResponse<JsonNode> response = httpClient.sendRequest(
                AUTH_URL_KUBERNETES,
                "POST",
                payload);

        if (!RestClient.isSuccessfulResponse(response)) {
            logger.errorv(
                    "Login failed with response code: {0} body: {1}",
                    response.statusCode(),
                    response.body());
            throw new BaoClientException(
                    "Failed to log in to " + httpClient.getBaseUrl() + ". HTTP response code " + response.statusCode()
                    + " body: " + response.body(),
                    response.statusCode());
        }

        logger.debug("Login successful. Token obtained.");
        httpClient.withHeader("X-Vault-Token", response.body().path("auth").path("client_token").asText());
        tokenLeaseSeconds = response.body().path("auth").path("lease_duration").asLong(0);
        return this;
    }

    /**
     * Lease of the token from the last login, in seconds. It is 0 for a token without expiry and -1 before the
     * first login.
     */
    public long getTokenLeaseSeconds() {
        return tokenLeaseSeconds;
    }

    /**
     * Checks if OpenBao is up and running by querying the health endpoint.
     *
     * @return true if the service is ready, false otherwise.
     */
    public boolean isReady() {
        HttpResponse<JsonNode> response = httpClient.sendRequest(
                "v1/sys/health",
                "GET");
        return RestClient.isSuccessfulResponse(response);
    }

    /**
     * Writes data to the specified path in OpenBao API using a POST request.
     *
     * @param path The path to write data to.
     * @param data The key-value pairs to write.
     * @return This BaoClient instance for method chaining.
     * @throws BaoClientException if the operation fails.
     */
    public BaoClient write(String path, Map<String, String> data) {
        BaoPaths.requirePath(path, "Path");
        HttpResponse<JsonNode> response = httpClient.sendRequest(
                "v1/" + path,
                "POST",
                new HashMap<String, Object>(data));

        if (!RestClient.isSuccessfulResponse(response)) {
            logger.errorv(
                    "Failed to write data. Response code: {0} body: {1}",
                    response.statusCode(),
                    response.body());
            throw new BaoClientException("Failed to write data to path '" + path + "': '" + response.body() + "'",
                    response.statusCode());
        }
        logger.debug("Successfully wrote data to path: '" + path + "'");
        return this;
    }

    /**
     * Lists secret keys under a given path in KVv1 store.
     *
     * @param kvMountPath      The mount path of the KV store.
     * @param secretPathPrefix The prefix path under which to list keys (e.g.
     *                         "my-app").
     * @return A list of secret keys.
     * @throws BaoClientException if the operation fails.
     */
    public List<String> kv1ListKeys(String kvMountPath, String secretPathPrefix) {
        if (secretPathPrefix == null) {
            secretPathPrefix = "";
        }
        requireMountAndPath(kvMountPath, secretPathPrefix.isEmpty() ? null : secretPathPrefix);
        String listPath = "v1/" + kvMountPath + "/" + (secretPathPrefix.isEmpty() ? "" : secretPathPrefix + "/");

        HttpResponse<JsonNode> response = httpClient.sendRequest(
                listPath,
                "LIST");

        if (response.statusCode() == 404) {
            // If the path does not exist, return an empty list.
            logger.debugv("No keys found at path: {0}. Returning empty list.", listPath);
            return List.of();
        }

        if (!RestClient.isSuccessfulResponse(response)) {
            logger.errorv(
                    "Failed to list keys. Path: {0} Response code: {1} body: {2}",
                    listPath, response.statusCode(), response.body());
            throw new BaoClientException("Failed to list keys from path '" + secretPathPrefix + "': HTTP "
                    + response.statusCode() + " Body: '" + response.body() + "'", response.statusCode());
        }

        JsonNode keysNode = response.body().path("data").path("keys");
        return fromJsonNodeToListString(keysNode);
    }

    /**
     * Retrieves a secret from KVv1 store.
     *
     * @param kvMountPath The mount path of the KV store.
     * @param secretPath  The full path to the secret (e.g. "my-app/secret").
     * @return A map representing the secret data.
     * @throws BaoClientException if the operation fails.
     */
    public Map<String, String> kv1Get(String kvMountPath, String secretPath) {
        requireMountAndPath(kvMountPath, secretPath);
        HttpResponse<JsonNode> response = httpClient.sendRequest(
                "v1/" + kvMountPath + "/" + secretPath,
                "GET");

        if (!RestClient.isSuccessfulResponse(response)) {
            logger.errorv(
                    "Failed to read data. Response code: {0} body: {1}",
                    response.statusCode(),
                    response.body());
            throw new BaoClientException(
                    "Failed to read data from path '" + secretPath + "': '" + response.body() + "'",
                    response.statusCode());
        }
        return fromJsonNodeToMapStringString(response.body().path("data"));
    }

    /**
     * Insert or update a secret in KVv1 store.
     *
     * @param kvMountPath The mount path of the KV store.
     * @param secretPath  The full path to the secret to insert or update (e.g.
     *                    "my-app/secret").
     * @param data        The key-value pairs to store in the secret.
     * @return This BaoClient instance for method chaining.
     * @throws BaoClientException if the operation fails.
     */
    public BaoClient kv1Upsert(String kvMountPath, String secretPath, Map<String, String> data) {
        write(kvMountPath + "/" + secretPath, data);
        return this;
    }

    /**
     * Deletes a secret from KVv1 store.
     *
     * @param kvMountPath The mount path of the KV store.
     * @param secretPath  The full path to the secret to delete (e.g.
     *                    "my-app/secret").
     * @throws BaoClientException if the operation fails.
     */
    public void kv1Delete(String kvMountPath, String secretPath) {
        requireMountAndPath(kvMountPath, secretPath);
        HttpResponse<JsonNode> response = httpClient.sendRequest(
                "v1/" + kvMountPath + "/" + secretPath,
                "DELETE");

        if (!RestClient.isSuccessfulResponse(response)) {
            logger.errorv(
                    "Failed to delete secret. Response code: {0} body: {1}",
                    response.statusCode(),
                    response.body());
            throw new BaoClientException(
                    "Failed to delete secret at path '" + secretPath + "': '" + response.body() + "'",
                    response.statusCode());
        }
        logger.debug("Successfully deleted secret at path: '" + secretPath + "'");
    }

    /**
     * Lists secret keys under a given path in KVv2 store. Like {@link #kv1ListKeys}, it returns only direct
     * children, sub-paths end with "/", and a path that does not exist gives an empty list.
     *
     * @param kvMountPath      The mount path of the KV store.
     * @param secretPathPrefix The prefix path under which to list keys (e.g.
     *                         "my-app").
     * @return A list of secret keys.
     * @throws BaoClientException if the operation fails.
     */
    public List<String> kv2ListKeys(String kvMountPath, String secretPathPrefix) {
        if (secretPathPrefix == null) {
            secretPathPrefix = "";
        }
        requireMountAndPath(kvMountPath, secretPathPrefix.isEmpty() ? null : secretPathPrefix);
        String listPath = "v1/" + kvMountPath + "/metadata/"
                + (secretPathPrefix.isEmpty() ? "" : secretPathPrefix + "/");

        // LIST rather than SCAN, because LIST works with both OpenBao and HashiCorp Vault and needs only the
        // "list" capability.
        HttpResponse<JsonNode> response = httpClient.sendRequest(
                listPath,
                "LIST");

        if (response.statusCode() == 404) {
            logger.debugv("No keys found at path: {0}. Returning empty list.", listPath);
            return List.of();
        }

        if (!RestClient.isSuccessfulResponse(response)) {
            logger.errorv(
                    "Failed to list keys. Path: {0} Response code: {1} body: {2}",
                    listPath, response.statusCode(), response.body());
            throw new BaoClientException("Failed to list keys from path '" + secretPathPrefix + "': HTTP "
                    + response.statusCode() + " Body: '" + response.body() + "'", response.statusCode());
        }

        JsonNode keysNode = response.body().path("data").path("keys");
        return fromJsonNodeToListString(keysNode);
    }

    /**
     * Retrieves a secret from KVv2 store.
     *
     * @param kvMountPath The mount path of the KV store.
     * @param secretPath  The full path to the secret (e.g. "my-app/secret").
     * @return A map representing the secret data.
     * @throws BaoClientException if the operation fails.
     */
    public Map<String, String> kv2Get(String kvMountPath, String secretPath) {
        requireMountAndPath(kvMountPath, secretPath);
        HttpResponse<JsonNode> response = httpClient.sendRequest(
                "v1/" + kvMountPath + "/data/" + secretPath,
                "GET");

        if (!RestClient.isSuccessfulResponse(response)) {
            logger.errorv(
                    "Failed to read data. Response code: {0} body: {1}",
                    response.statusCode(),
                    response.body());
            throw new BaoClientException(
                    "Failed to read data from path '" + secretPath + "': '" + response.body() + "'",
                    response.statusCode());
        }

        JsonNode rootNode = response.body();
        if (!rootNode.has("data") ||
                !rootNode.path("data").has("data")) {

            logger.errorv("Secret not found at path {1}", secretPath);
            throw new BaoClientException("Secret not found at path '" + secretPath + "'", response.statusCode());
        }

        return fromJsonNodeToMapStringString(rootNode.path("data").path("data"));
    }

    /**
     * Insert or update a secret in KVv2 store.
     *
     * @param kvMountPath The mount path of the KV store.
     * @param secretPath  The full path to the secret (e.g. "my-app/secret").
     * @param data        The key-value pairs to store in the secret.
     * @return This BaoClient instance for method chaining.
     * @throws BaoClientException if the operation fails.
     */
    public BaoClient kv2Upsert(String kvMountPath, String secretPath, Map<String, String> data) {
        requireMountAndPath(kvMountPath, secretPath);
        // KVv2 expects the secret as a JSON object in the "data" field: {"data": {"key": "value"}}.
        Map<String, Object> body = new HashMap<>();
        body.put("data", data);

        HttpResponse<JsonNode> response = httpClient.sendRequest(
                "v1/" + kvMountPath + "/data/" + secretPath,
                "POST",
                body);

        if (!RestClient.isSuccessfulResponse(response)) {
            logger.errorv(
                    "Failed to write data. Response code: {0} body: {1}",
                    response.statusCode(),
                    response.body());
            throw new BaoClientException("Failed to write data to path '" + secretPath + "': '" + response.body() + "'",
                    response.statusCode());
        }
        logger.debug("Successfully wrote data to path: '" + secretPath + "'");
        return this;
    }

    /**
     * Encrypts data with a Transit key. The key is created on first use if the token's policy allows it.
     *
     * @param associatedData Bound to the ciphertext. The same value is required to decrypt. Requires an AEAD key
     *                       type such as aes256-gcm96.
     * @return Ciphertext in the form "vault:v1:...".
     * @throws BaoClientException if the operation fails.
     */
    public String transitEncrypt(String transitMountPath, String keyName, byte[] plaintext, byte[] associatedData) {
        requireMountAndKey(transitMountPath, keyName);
        Map<String, Object> body = new HashMap<>();
        body.put("plaintext", Base64.getEncoder().encodeToString(plaintext));
        body.put("associated_data", Base64.getEncoder().encodeToString(associatedData));

        HttpResponse<JsonNode> response = httpClient.sendRequest(
                "v1/" + transitMountPath + "/encrypt/" + keyName,
                "POST",
                body);

        if (!RestClient.isSuccessfulResponse(response)) {
            throw new BaoClientException("Failed to encrypt with Transit key '" + keyName + "': HTTP "
                    + response.statusCode() + " body: '" + response.body() + "'", response.statusCode());
        }
        JsonNode ciphertext = response.body().path("data").path("ciphertext");
        if (!ciphertext.isTextual() || ciphertext.asText().isEmpty()) {
            throw new BaoClientException("Transit encrypt with key '" + keyName + "' returned no ciphertext: HTTP "
                    + response.statusCode() + " body: '" + response.body() + "'", response.statusCode());
        }
        return ciphertext.asText();
    }

    /**
     * Decrypts ciphertext from {@link #transitEncrypt}.
     *
     * @throws CiphertextRejectedException if Transit answers HTTP 400: malformed ciphertext, associated data that
     *                                     does not match, a key version that does not exist, or a missing key.
     * @throws BaoClientException          if the operation fails otherwise.
     */
    public byte[] transitDecrypt(String transitMountPath, String keyName, String ciphertext, byte[] associatedData) {
        requireMountAndKey(transitMountPath, keyName);
        Map<String, Object> body = new HashMap<>();
        body.put("ciphertext", ciphertext);
        body.put("associated_data", Base64.getEncoder().encodeToString(associatedData));

        HttpResponse<JsonNode> response = httpClient.sendRequest(
                "v1/" + transitMountPath + "/decrypt/" + keyName,
                "POST",
                body);

        if (!RestClient.isSuccessfulResponse(response)) {
            String message = "Failed to decrypt with Transit key '" + keyName + "': HTTP " + response.statusCode()
                    + " body: '" + response.body() + "'";
            if (response.statusCode() == 400) {
                throw new CiphertextRejectedException(message);
            }
            throw new BaoClientException(message, response.statusCode());
        }
        // Empty plaintext is returned as "" and is valid. A missing field is an error.
        JsonNode plaintext = response.body().path("data").path("plaintext");
        if (!plaintext.isTextual()) {
            throw new BaoClientException("Transit decrypt with key '" + keyName + "' returned no plaintext: HTTP "
                    + response.statusCode() + " body: '" + response.body() + "'", response.statusCode());
        }
        return Base64.getDecoder().decode(plaintext.asText());
    }

    private static void requireMountAndPath(String mountPath, String path) {
        BaoPaths.requirePath(mountPath, "Mount path");
        if (path != null) {
            BaoPaths.requirePath(path, "Secret path");
        }
    }

    private static void requireMountAndKey(String mountPath, String keyName) {
        BaoPaths.requirePath(mountPath, "Mount path");
        BaoPaths.requireSegment(keyName, "Transit key name");
    }

    // Helper methods for JSON conversion.

    private List<String> fromJsonNodeToListString(JsonNode arrayNode) {
        if (arrayNode == null || !arrayNode.isArray()) {
            return List.of(); // Return empty list if the node is null or not an array.
        }
        return StreamSupport.stream(arrayNode.spliterator(), false)
                .map(JsonNode::asText)
                .toList();
    }

    private Map<String, String> fromJsonNodeToMapStringString(JsonNode objectNode) {
        Map<String, String> map = new HashMap<>();
        if (objectNode == null || !objectNode.isObject()) {
            return map; // Return empty map if the node is null or not an object.
        }
        objectNode.properties().forEach(entry -> {
            String key = entry.getKey();
            String value = entry.getValue().asText();
            map.put(key, value);
        });
        return map;
    }

    /**
     * Exception class for handling client errors.
     */
    public static class BaoClientException extends RuntimeException {
        private final int statusCode;

        public BaoClientException(String message) {
            super(message);
            this.statusCode = -1;
        }

        public BaoClientException(String message, Throwable cause) {
            super(message, cause);
            this.statusCode = -1;
        }

        public BaoClientException(String message, int statusCode) {
            super(message);
            this.statusCode = statusCode;
        }

        public int getStatusCode() {
            return statusCode;
        }
    }

    /** Transit answered a decrypt with HTTP 400, so the request is unusable as is; an outage gives other errors. */
    public static class CiphertextRejectedException extends BaoClientException {
        public CiphertextRejectedException(String message) {
            super(message, 400);
        }
    }
}
