/**
 * Copyright (c) 2025 OpenInfra Foundation Europe and others.
 *
 * All rights reserved. This program and the accompanying materials
 * are made available under the terms of the Apache License, Version 2.0
 * which accompanies this distribution, and is available at
 * http://www.apache.org/licenses/LICENSE-2.0
 */

package io.github.nordix.keycloak.services.keys;

import java.math.BigInteger;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.junit.jupiter.api.Assertions;
import org.keycloak.representations.idm.ClientRepresentation;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

import io.github.nordix.junit.Json;

/**
 * Requests that make Keycloak use a realm key of a given type, and the clients they need. Signature keys sign access
 * tokens. The HS512 key signs and verifies refresh tokens. The AES key encrypts and decrypts the KC_RESTART cookie.
 * RSA-OAEP and ECDH-ES keys decrypt encrypted request objects.
 */
final class RealmKeyUsage {

    static final String CLIENT_SECRET = "realm-keys-secret";
    static final String RS256_CLIENT = "realm-keys-client";
    static final String ES256_CLIENT = "es256-client";
    static final String EDDSA_CLIENT = "eddsa-client";
    static final String REFRESH_CLIENT = "refresh-client";
    static final String BROWSER_CLIENT = "browser-client";
    private static final String REDIRECT_URI = "http://localhost/callback";

    private static final HttpClient HTTP = HttpClient.newHttpClient();
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final Pattern FORM_ACTION = Pattern.compile("action=\"([^\"]+)\"");

    private final String realm;

    RealmKeyUsage(String realm) {
        this.realm = realm;
    }

    static List<ClientRepresentation> clients() {
        return List.of(
                serviceClient(RS256_CLIENT, Map.of()),
                serviceClient(ES256_CLIENT, Map.of("access.token.signed.response.alg", "ES256")),
                serviceClient(EDDSA_CLIENT, Map.of("access.token.signed.response.alg", "EdDSA")),
                serviceClient(REFRESH_CLIENT, Map.of("client_credentials.use_refresh_token", "true")),
                browserClient());
    }

    private static ClientRepresentation serviceClient(String clientId, Map<String, String> attributes) {
        ClientRepresentation client = new ClientRepresentation();
        client.setClientId(clientId);
        client.setSecret(CLIENT_SECRET);
        client.setPublicClient(false);
        client.setServiceAccountsEnabled(true);
        client.setStandardFlowEnabled(false);
        client.setAttributes(attributes);
        return client;
    }

    private static ClientRepresentation browserClient() {
        ClientRepresentation client = new ClientRepresentation();
        client.setClientId(BROWSER_CLIENT);
        client.setPublicClient(true);
        client.setStandardFlowEnabled(true);
        client.setRedirectUris(List.of(REDIRECT_URI));
        return client;
    }

    JsonNode clientCredentials(String baseUrl, String clientId) throws Exception {
        return tokenRequest(baseUrl, "grant_type=client_credentials&client_id=" + clientId
                + "&client_secret=" + CLIENT_SECRET);
    }

    String accessToken(String baseUrl, String clientId) throws Exception {
        return clientCredentials(baseUrl, clientId).get("access_token").asText();
    }

    /** Getting and redeeming the refresh token use the HS512 key. Returns the kid of the token. */
    String refreshToken(String baseUrl) throws Exception {
        String refreshToken = clientCredentials(baseUrl, REFRESH_CLIENT).get("refresh_token").asText();
        JsonNode header = header(refreshToken);
        Assertions.assertEquals("HS512", header.get("alg").asText());
        tokenRequest(baseUrl, "grant_type=refresh_token&client_id=" + REFRESH_CLIENT + "&client_secret="
                + CLIENT_SECRET + "&refresh_token=" + refreshToken);
        return header.get("kid").asText();
    }

    /**
     * The login page sets the KC_RESTART cookie, which is encrypted with the AES key. Restarting the login with only
     * that cookie and no auth session cookie makes Keycloak decrypt it. Returns the kid of the cookie.
     */
    String restartLogin(String baseUrl) throws Exception {
        HttpResponse<String> login = get(baseUrl + authorizationPath(""));
        Assertions.assertEquals(200, login.statusCode(), login.body());
        String cookie = login.headers().allValues("Set-Cookie").stream()
                .filter(c -> c.startsWith("KC_RESTART="))
                .map(c -> c.substring(0, c.indexOf(';')))
                .findFirst().orElseThrow(() -> new AssertionError("no KC_RESTART cookie"));
        JsonNode header = header(cookie.substring("KC_RESTART=".length()));
        Assertions.assertEquals("dir", header.get("alg").asText());

        Matcher action = FORM_ACTION.matcher(login.body());
        Assertions.assertTrue(action.find(), "login form");
        HttpResponse<String> restart = HTTP.send(HttpRequest.newBuilder(URI.create(action.group(1).replace("&amp;", "&")))
                .header("Cookie", cookie).build(), HttpResponse.BodyHandlers.ofString());
        // A restarted login redirects to a new login page. A cookie that cannot be decrypted gives status 400.
        Assertions.assertEquals(302, restart.statusCode(), restart.body());
        return header.get("kid").asText();
    }

    /**
     * The request object is encrypted to the realm key. Keycloak shows the login page only if it decrypted the
     * request object.
     */
    void encryptedRequestObject(String baseUrl, String kid, String algorithm, PublicKey publicKey) throws Exception {
        HttpResponse<String> response = sendEncryptedRequestObject(baseUrl, kid, algorithm, publicKey);
        Assertions.assertEquals(200, response.statusCode(), response.body());
        Assertions.assertTrue(response.body().contains("kc-form-login"), "login page");
    }

    /** Like {@link #encryptedRequestObject} but does not check the response. */
    HttpResponse<String> sendEncryptedRequestObject(String baseUrl, String kid, String algorithm,
            PublicKey publicKey) throws Exception {
        ObjectNode claims = Json.MAPPER.createObjectNode()
                .put("client_id", BROWSER_CLIENT)
                .put("response_type", "code")
                .put("redirect_uri", REDIRECT_URI)
                .put("scope", "openid");
        String requestObject = b64("{\"alg\":\"none\"}".getBytes(StandardCharsets.UTF_8)) + "."
                + b64(claims.toString().getBytes(StandardCharsets.UTF_8)) + ".";
        String jwe = switch (algorithm) {
            case "RSA-OAEP" -> rsaOaepJwe(kid, publicKey, requestObject.getBytes(StandardCharsets.UTF_8));
            case "ECDH-ES" -> ecdhEsJwe(kid, (ECPublicKey) publicKey, requestObject.getBytes(StandardCharsets.UTF_8));
            default -> throw new IllegalArgumentException(algorithm);
        };
        return get(baseUrl + authorizationPath("&request=" + jwe));
    }

    /**
     * Uses the HS512 key for the auth session and identity cookies and the refresh token, the AES key for
     * KC_RESTART, and the RS256 key for the access and ID tokens.
     */
    void browserLogin(String baseUrl, String username, String password) throws Exception {
        HttpResponse<String> login = get(baseUrl + authorizationPath(""));
        Assertions.assertEquals(200, login.statusCode(), login.body());
        String cookies = String.join("; ", login.headers().allValues("Set-Cookie").stream()
                .map(c -> c.substring(0, c.indexOf(';'))).toList());
        Matcher action = FORM_ACTION.matcher(login.body());
        Assertions.assertTrue(action.find(), "login form");

        HttpResponse<String> submit = HTTP.send(HttpRequest.newBuilder(URI.create(action.group(1).replace("&amp;", "&")))
                .header("Cookie", cookies)
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString("username=" + username + "&password=" + password))
                .build(), HttpResponse.BodyHandlers.ofString());
        Assertions.assertEquals(302, submit.statusCode(), submit.body());
        String location = submit.headers().firstValue("Location").orElseThrow();
        Matcher code = Pattern.compile("[?&]code=([^&]+)").matcher(location);
        Assertions.assertTrue(code.find(), location);

        JsonNode tokens = tokenRequest(baseUrl, "grant_type=authorization_code&client_id=" + BROWSER_CLIENT
                + "&code=" + code.group(1) + "&redirect_uri=" + URLEncoder.encode(REDIRECT_URI, StandardCharsets.UTF_8));
        Assertions.assertTrue(tokens.has("id_token"), tokens.toString());
    }

    /** Also checks that the token header has the given kid. */
    static void verifySignature(String jws, String kid, PublicKey publicKey) throws Exception {
        String[] parts = jws.split("\\.");
        JsonNode header = header(jws);
        Assertions.assertEquals(kid, header.get("kid").asText());
        String javaAlgorithm = switch (header.get("alg").asText()) {
            case "RS256" -> "SHA256withRSA";
            case "ES256" -> "SHA256withECDSAinP1363Format";
            case "EdDSA" -> "EdDSA";
            default -> throw new IllegalArgumentException(header.toString());
        };
        Signature signature = Signature.getInstance(javaAlgorithm);
        signature.initVerify(publicKey);
        signature.update((parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII));
        Assertions.assertTrue(signature.verify(Base64.getUrlDecoder().decode(parts[2])), "token signature");
    }

    static JsonNode header(String jose) throws Exception {
        return Json.MAPPER.readTree(Base64.getUrlDecoder().decode(jose.substring(0, jose.indexOf('.'))));
    }

    private String authorizationPath(String extraParameters) {
        return "/realms/" + realm + "/protocol/openid-connect/auth?client_id=" + BROWSER_CLIENT
                + "&response_type=code&scope=openid&redirect_uri="
                + URLEncoder.encode(REDIRECT_URI, StandardCharsets.UTF_8) + extraParameters;
    }

    private JsonNode tokenRequest(String baseUrl, String form) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(
                URI.create(baseUrl + "/realms/" + realm + "/protocol/openid-connect/token"))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(form))
                .build();
        HttpResponse<String> response = HTTP.send(request, HttpResponse.BodyHandlers.ofString());
        Assertions.assertEquals(200, response.statusCode(), response.body());
        return Json.parse(response.body());
    }

    private static HttpResponse<String> get(String url) throws Exception {
        return HTTP.send(HttpRequest.newBuilder(URI.create(url)).build(), HttpResponse.BodyHandlers.ofString());
    }

    private static String rsaOaepJwe(String kid, PublicKey publicKey, byte[] plaintext)
            throws GeneralSecurityException {
        byte[] cek = randomBytes(32);
        Cipher rsa = Cipher.getInstance("RSA/ECB/OAEPWithSHA-1AndMGF1Padding");
        rsa.init(Cipher.ENCRYPT_MODE, publicKey);
        ObjectNode header = Json.MAPPER.createObjectNode().put("alg", "RSA-OAEP").put("enc", "A256GCM")
                .put("kid", kid);
        return a256gcm(header, rsa.doFinal(cek), cek, plaintext);
    }

    /**
     * In direct key agreement mode the content key is derived from an ephemeral key pair, and the encrypted key is
     * empty.
     */
    private static String ecdhEsJwe(String kid, ECPublicKey publicKey, byte[] plaintext)
            throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(publicKey.getParams());
        KeyPair ephemeral = generator.generateKeyPair();
        KeyAgreement agreement = KeyAgreement.getInstance("ECDH");
        agreement.init(ephemeral.getPrivate());
        agreement.doPhase(publicKey, true);
        byte[] cek = concatKdf(agreement.generateSecret(), "A256GCM", 256);

        ECPublicKey epk = (ECPublicKey) ephemeral.getPublic();
        int size = (publicKey.getParams().getCurve().getField().getFieldSize() + 7) / 8;
        ObjectNode header = Json.MAPPER.createObjectNode().put("alg", "ECDH-ES").put("enc", "A256GCM")
                .put("kid", kid);
        header.putObject("epk")
                .put("kty", "EC")
                .put("crv", "P-" + publicKey.getParams().getCurve().getField().getFieldSize())
                .put("x", b64(unsigned(epk.getW().getAffineX(), size)))
                .put("y", b64(unsigned(epk.getW().getAffineY(), size)));
        return a256gcm(header, new byte[0], cek, plaintext);
    }

    /**
     * Concat KDF of RFC 7518 section 4.6.2 with empty PartyUInfo and PartyVInfo. One SHA-256 round covers keys up to
     * 256 bits.
     */
    private static byte[] concatKdf(byte[] sharedSecret, String algorithmId, int keyBits)
            throws GeneralSecurityException {
        byte[] id = algorithmId.getBytes(StandardCharsets.US_ASCII);
        ByteBuffer input = ByteBuffer.allocate(4 + sharedSecret.length + 4 + id.length + 4 + 4 + 4)
                .putInt(1).put(sharedSecret).putInt(id.length).put(id).putInt(0).putInt(0).putInt(keyBits);
        return Arrays.copyOf(MessageDigest.getInstance("SHA-256").digest(input.array()), keyBits / 8);
    }

    private static String a256gcm(ObjectNode header, byte[] encryptedKey, byte[] cek, byte[] plaintext)
            throws GeneralSecurityException {
        String encodedHeader = b64(header.toString().getBytes(StandardCharsets.UTF_8));
        byte[] iv = randomBytes(12);
        Cipher aes = Cipher.getInstance("AES/GCM/NoPadding");
        aes.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(cek, "AES"), new GCMParameterSpec(128, iv));
        aes.updateAAD(encodedHeader.getBytes(StandardCharsets.US_ASCII));
        byte[] output = aes.doFinal(plaintext);
        byte[] ciphertext = Arrays.copyOf(output, output.length - 16);
        byte[] tag = Arrays.copyOfRange(output, output.length - 16, output.length);
        return encodedHeader + "." + b64(encryptedKey) + "." + b64(iv) + "." + b64(ciphertext) + "." + b64(tag);
    }

    private static byte[] unsigned(BigInteger value, int size) {
        byte[] bytes = value.toByteArray();
        byte[] result = new byte[size];
        int length = Math.min(bytes.length, size);
        System.arraycopy(bytes, bytes.length - length, result, size - length, length);
        return result;
    }

    private static byte[] randomBytes(int length) {
        byte[] bytes = new byte[length];
        RANDOM.nextBytes(bytes);
        return bytes;
    }

    private static String b64(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
}
