/**
 * Copyright (c) 2025 OpenInfra Foundation Europe and others.
 *
 * All rights reserved. This program and the accompanying materials
 * are made available under the terms of the Apache License, Version 2.0
 * which accompanies this distribution, and is available at
 * http://www.apache.org/licenses/LICENSE-2.0
 */

package io.github.nordix.keycloak.services.keys;

import static io.github.nordix.environment.TestEnvironment.KEYCLOAK_0_URL;
import static io.github.nordix.environment.TestEnvironment.KEYCLOAK_1_URL;
import static io.github.nordix.environment.TestEnvironment.OPENBAO_METRICS_URL;
import static io.github.nordix.environment.TestEnvironment.OPENBAO_URL;
import static io.github.nordix.environment.TestEnvironment.REALM_KEYS_TRANSIT_CALLS;
import static io.github.nordix.environment.TestEnvironment.keycloakUrl;
import static io.github.nordix.environment.TestEnvironment.literal;
import static io.github.nordix.environment.TestEnvironment.sql;
import static io.github.nordix.keycloak.services.keys.RealmKeyUsage.EDDSA_CLIENT;
import static io.github.nordix.keycloak.services.keys.RealmKeyUsage.ES256_CLIENT;
import static io.github.nordix.keycloak.services.keys.RealmKeyUsage.RS256_CLIENT;
import static io.github.nordix.keycloak.services.keys.RealmKeyUsage.verifySignature;

import java.io.ByteArrayInputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.keycloak.common.util.Base64Url;
import org.keycloak.common.util.MultivaluedHashMap;
import org.keycloak.representations.idm.ComponentRepresentation;
import org.keycloak.representations.idm.CredentialRepresentation;
import org.keycloak.representations.idm.RealmRepresentation;
import org.keycloak.representations.idm.UserRepresentation;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

import io.github.nordix.baoclient.BaoClient;
import io.github.nordix.environment.TestEnvironment;
import io.github.nordix.junit.Json;
import io.github.nordix.junit.KeycloakRestClientExtension;
import io.github.nordix.junit.LoggingExtension;
import io.github.nordix.junit.ManagedRealm;
import io.github.nordix.junit.Metrics;

/**
 * The secret part of generated realm keys is stored as Transit ciphertext and decrypted once per node on first use.
 * Cleartext keys written before the provider was installed keep working until they are migrated.
 *
 * Tests that need a key that no node has decrypted yet add their own key provider. It has a higher priority than the
 * default keys of the realm, so it becomes the active key.
 */
@ExtendWith(LoggingExtension.class)
class RealmKeysIT {

    private static final String TEST_KEY_NAME = "test-rsa-key";

    private static final String CIPHERTEXT_PREFIX = "vault:v1:";
    private static final String TRANSIT_KEY_FIELD = "secretsProviderTransitKey";
    private static final String REALM_KEYS_TRANSIT_KEY = "keycloak-realm-keys";
    private static final String SECRET_SIZE_FIELD = "secretsProviderSecretSize";
    private static final byte[] ASSOCIATED_DATA = "keycloak-realm-key:v1".getBytes(StandardCharsets.UTF_8);

    private static final List<String> PROTECTED_PROVIDERS = List.of("rsa-generated", "rsa-enc-generated",
            "hmac-generated", "aes-generated", "ecdsa-generated", "eddsa-generated", "ecdh-generated");

    /**
     * Key types other than rsa-generated, which has its own tests. Changing regenerateField to regenerateValue makes
     * the provider generate a new key.
     */
    enum KeyType {
        RSA_ENC("rsa-enc-generated", "privateKey", "certificate", Map.of("algorithm", "RSA-OAEP"),
                "keySize", "3072"),
        HMAC("hmac-generated", "secret", null, Map.of("algorithm", "HS512", "secretSize", "64"), "secretSize",
                "128"),
        AES("aes-generated", "secret", null, Map.of(), "secretSize", "16"),
        ECDSA("ecdsa-generated", "ecdsaPrivateKey", "ecdsaPublicKey", Map.of("ecdsaEllipticCurveKey", "P-256"),
                "ecdsaEllipticCurveKey", "P-384"),
        EDDSA("eddsa-generated", "eddsaPrivateKey", "eddsaPublicKey", Map.of("eddsaEllipticCurveKey", "Ed25519"),
                "eddsaEllipticCurveKey", "Ed448"),
        ECDH("ecdh-generated", "ecdhPrivateKey", "ecdhPublicKey",
                Map.of("ecdhEllipticCurveKey", "P-256", "ecdhAlgorithm", "ECDH-ES"), "ecdhEllipticCurveKey", "P-384");

        final String providerId;
        final String sensitiveField;
        final String publicField;
        final Map<String, String> config;
        final String regenerateField;
        final String regenerateValue;

        KeyType(String providerId, String sensitiveField, String publicField, Map<String, String> config,
                String regenerateField, String regenerateValue) {
            this.providerId = providerId;
            this.sensitiveField = sensitiveField;
            this.publicField = publicField;
            this.config = config;
            this.regenerateField = regenerateField;
            this.regenerateValue = regenerateValue;
        }

        boolean isSecretKey() {
            return publicField == null;
        }

        String testKeyName() {
            return "test-" + providerId;
        }
    }

    private static final HttpClient HTTP = HttpClient.newHttpClient();

    @RegisterExtension
    private static final KeycloakRestClientExtension keycloak0 = new KeycloakRestClientExtension(KEYCLOAK_0_URL);

    @RegisterExtension
    private static final KeycloakRestClientExtension keycloak1 = new KeycloakRestClientExtension(KEYCLOAK_1_URL);

    @RegisterExtension
    private static final ManagedRealm realm = new ManagedRealm(keycloak0, RealmKeysIT::realmConfig);

    private static final String REALM_NAME = "realm-keys-it";

    private static final RealmKeyUsage usage = new RealmKeyUsage(REALM_NAME);

    private static RealmRepresentation realmConfig() {
        RealmRepresentation rep = new RealmRepresentation();
        rep.setRealm(REALM_NAME);
        rep.setEnabled(true);
        rep.setClients(RealmKeyUsage.clients());
        return rep;
    }

    @Test
    void providersReplaceBuiltInFactories() {
        // Built-in factories have order 0.
        JsonNode providers = keycloak0.sendRequest("/admin/serverinfo", "GET").body()
                .get("providers").get("keys").get("providers");
        for (String providerId : PROTECTED_PROVIDERS) {
            Assertions.assertEquals(1, providers.get(providerId).get("order").asInt(), providerId);
        }
    }

    @Test
    void newRealmStoresKeyMaterialAsCiphertext() {
        // Keycloak creates these four key providers for a new realm.
        Map<String, String> sensitiveFields = Map.of("rsa-generated", "privateKey", "rsa-enc-generated",
                "privateKey", "hmac-generated", "secret", "aes-generated", "secret");
        Map<String, String> componentIds = new HashMap<>();
        for (JsonNode component : keyComponents()) {
            componentIds.put(component.get("providerId").asText(), component.get("id").asText());
        }
        Assertions.assertTrue(componentIds.keySet().containsAll(sensitiveFields.keySet()), componentIds.toString());

        sensitiveFields.forEach((providerId, field) -> {
            Map<String, String> stored = storedConfig(componentIds.get(providerId));
            Assertions.assertTrue(stored.get(field).startsWith(CIPHERTEXT_PREFIX), providerId + ": " + stored);
            Assertions.assertEquals("keycloak-realm-keys", stored.get(TRANSIT_KEY_FIELD), providerId);
        });
        Map<String, String> rsa = storedConfig(componentIds.get("rsa-generated"));
        Assertions.assertTrue(rsa.get("certificate").startsWith("MII"), "certificate stays cleartext");

        // Admin REST never returns the stored private key or the Transit key name.
        JsonNode config = component(componentIds.get("rsa-generated")).get("config");
        Assertions.assertFalse(config.has("privateKey"));
        Assertions.assertFalse(config.has(TRANSIT_KEY_FIELD));
    }

    @ParameterizedTest(name = "key created on keycloak-{0}, first used on keycloak-{1}")
    @CsvSource({ "0, 1", "1, 0" })
    void privateKeyIsDecryptedOncePerNode(int writer, int reader) throws Exception {
        Metrics metrics = new Metrics(OPENBAO_METRICS_URL);
        addTestKey(admin(writer));
        Assertions.assertEquals(1, metrics.counterIncrement(REALM_KEYS_TRANSIT_CALLS), "one encrypt");
        String kid = activeKid();

        // JWKS needs only the public key.
        metrics.resetMetrics();
        HttpResponse<String> jwks = get(keycloakUrl(reader), "/realms/" + realm.name() + "/protocol/openid-connect/certs");
        Assertions.assertEquals(200, jwks.statusCode());
        Assertions.assertTrue(jwks.body().contains(kid));
        Assertions.assertEquals(0, metrics.counterIncrement(REALM_KEYS_TRANSIT_CALLS), "JWKS must not call Transit");

        for (int i = 0; i < 3; i++) {
            verifySignature(clientCredentialsToken(keycloakUrl(reader)), kid, publicKey(kid));
        }
        Assertions.assertEquals(1, metrics.counterIncrement(REALM_KEYS_TRANSIT_CALLS), "one decrypt on reader");

        for (int i = 0; i < 3; i++) {
            verifySignature(clientCredentialsToken(keycloakUrl(writer)), kid, publicKey(kid));
        }
        Assertions.assertEquals(2, metrics.counterIncrement(REALM_KEYS_TRANSIT_CALLS), "one decrypt on writer");
    }

    @ParameterizedTest(name = "edit on keycloak-{0}")
    @CsvSource({ "0", "1" })
    void adminEditKeepsCiphertextWithoutTransitCalls(int writer) throws Exception {
        String componentId = addTestKey(keycloak0);
        String kid = activeKid();
        // Decrypt and cache the key on both nodes.
        clientCredentialsToken(KEYCLOAK_0_URL);
        clientCredentialsToken(KEYCLOAK_1_URL);
        Map<String, String> before = storedConfig(componentId);

        Metrics metrics = new Metrics(OPENBAO_METRICS_URL);
        updateComponent(admin(writer), componentId, "priority", "250");
        // The edit invalidates the realm cache on both nodes. The decrypted key cache of the provider is kept.
        verifySignature(clientCredentialsToken(KEYCLOAK_0_URL), kid, publicKey(kid));
        verifySignature(clientCredentialsToken(KEYCLOAK_1_URL), kid, publicKey(kid));

        Map<String, String> after = storedConfig(componentId);
        Assertions.assertEquals(before.get("privateKey"), after.get("privateKey"));
        Assertions.assertEquals(before.get(TRANSIT_KEY_FIELD), after.get(TRANSIT_KEY_FIELD));
        Assertions.assertEquals("250", after.get("priority"));
        Assertions.assertEquals(0, metrics.counterIncrement(REALM_KEYS_TRANSIT_CALLS));
    }

    @Test
    void keySizeChangeGeneratesNewEncryptedKey() throws Exception {
        String componentId = addTestKey(keycloak0);
        String kidBefore = activeKid();
        Metrics metrics = new Metrics(OPENBAO_METRICS_URL);

        updateComponent(keycloak0, componentId, "keySize", "3072");
        String kidAfter = activeKid();
        verifySignature(clientCredentialsToken(KEYCLOAK_0_URL), kidAfter, publicKey(kidAfter));

        Assertions.assertNotEquals(kidBefore, kidAfter);
        Assertions.assertTrue(storedConfig(componentId).get("privateKey").startsWith(CIPHERTEXT_PREFIX));
        Assertions.assertEquals(2, metrics.counterIncrement(REALM_KEYS_TRANSIT_CALLS), "one encrypt, one decrypt");
    }

    @Test
    void cleartextKeyIsUsedAndEncryptedByMigration() throws Exception {
        String componentId = addTestKey(keycloak0);
        String kid = activeKid();

        // A key written before the provider was installed is cleartext in the database and has no Transit key name.
        Map<String, String> stored = storedConfig(componentId);
        String cleartext = new String(openBao().transitDecrypt("transit", stored.get(TRANSIT_KEY_FIELD),
                stored.get("privateKey"), ASSOCIATED_DATA), StandardCharsets.UTF_8);
        sql("update component_config set value = " + literal(cleartext) + " where component_id = "
                + literal(componentId) + " and name = 'privateKey'");
        sql("delete from component_config where component_id = " + literal(componentId) + " and name = "
                + literal(TRANSIT_KEY_FIELD));
        clearRealmCache();
        Assertions.assertTrue(storedConfig(componentId).get("privateKey").startsWith("MII"));

        // Cleartext keys are decoded as in built-in Keycloak, without calling Transit.
        Metrics metrics = new Metrics(OPENBAO_METRICS_URL);
        verifySignature(clientCredentialsToken(KEYCLOAK_0_URL), kid, publicKey(kid));
        Assertions.assertEquals(0, metrics.counterIncrement(REALM_KEYS_TRANSIT_CALLS));

        // Migration rewrites the key through the provider, which encrypts it.
        HttpResponse<JsonNode> resp = keycloak0.sendRequest(realm.path("/secrets-provider-realm-keys/encrypt"),
                "POST");
        Assertions.assertEquals(200, resp.statusCode(), String.valueOf(resp.body()));
        Assertions.assertTrue(resp.body().get("updated").toString().contains("\"" + TEST_KEY_NAME + "\""),
                resp.body().toString());

        verifySignature(clientCredentialsToken(KEYCLOAK_0_URL), kid, publicKey(kid));
        Assertions.assertTrue(storedConfig(componentId).get("privateKey").startsWith(CIPHERTEXT_PREFIX));
        Assertions.assertEquals(2, metrics.counterIncrement(REALM_KEYS_TRANSIT_CALLS), "one encrypt, one decrypt");
    }

    @Test
    void storedTransitKeyNameIsNotUsedForDecryption() throws Exception {
        // A realm admin can create a component with any config, including the Transit key name.
        Map<String, String> original = storedConfig(addTestKey(keycloak0));
        MultivaluedHashMap<String, String> config = new MultivaluedHashMap<>();
        config.putSingle("priority", "300");
        config.putSingle("privateKey", original.get("privateKey"));
        config.putSingle("certificate", original.get("certificate"));
        config.putSingle(TRANSIT_KEY_FIELD, "../../sys/health");
        ComponentRepresentation key = new ComponentRepresentation();
        key.setName("crafted-transit-key-name");
        key.setProviderId("rsa-generated");
        key.setProviderType("org.keycloak.keys.KeyProvider");
        key.setParentId(realm.id());
        key.setConfig(config);
        Metrics metrics = new Metrics(OPENBAO_METRICS_URL);
        String componentId = realm.addComponent(keycloak0, key);
        Assertions.assertEquals("../../sys/health", storedConfig(componentId).get(TRANSIT_KEY_FIELD));

        String kid = activeKid();
        verifySignature(clientCredentialsToken(KEYCLOAK_0_URL), kid, publicKey(kid));
        verifySignature(clientCredentialsToken(KEYCLOAK_1_URL), kid, publicKey(kid));
        Assertions.assertEquals(2, metrics.counterIncrement(REALM_KEYS_TRANSIT_CALLS),
                "one decrypt when saved on keycloak-0, one on keycloak-1");
    }

    @Test
    void unusableRsaCiphertextIsRejected() throws Exception {
        assertOnlyUsableCiphertextIsAccepted("rsa-generated", "privateKey", addTestKey(keycloak0));
    }

    @ParameterizedTest
    @EnumSource(KeyType.class)
    void unusableCiphertextIsRejected(KeyType type) throws Exception {
        assertOnlyUsableCiphertextIsAccepted(type.providerId, type.sensitiveField, addKey(keycloak0, type, Map.of()));
    }

    @Test
    void ecCiphertextIsRejectedAsEddsaKeyOnEveryNode() throws Exception {
        // keycloak-0 has the ECDSA key decoded in its cache, keycloak-1 has not decrypted it.
        String ecdsaId = addKey(keycloak0, KeyType.ECDSA, Map.of());
        use(KeyType.ECDSA, 0, kidOf(ecdsaId));
        String ecCiphertext = storedConfig(ecdsaId).get("ecdsaPrivateKey");
        Map<String, String> eddsa = storedConfig(addKey(keycloak0, KeyType.EDDSA, Map.of()));

        for (KeycloakRestClientExtension node : List.of(keycloak0, keycloak1)) {
            HttpResponse<JsonNode> resp = postCopy(node, "eddsa-generated", eddsa, "eddsaPrivateKey", ecCiphertext);
            Assertions.assertEquals(400, resp.statusCode(), String.valueOf(resp.body()));
        }
    }

    @Test
    void ecCiphertextAsSecretGivesTheSameResultOnEveryNode() throws Exception {
        // The decoded EC key is cached on keycloak-0. The secret decoder reads the same plaintext as bytes.
        String ecdsaId = addKey(keycloak0, KeyType.ECDSA, Map.of());
        use(KeyType.ECDSA, 0, kidOf(ecdsaId));
        String ecCiphertext = storedConfig(ecdsaId).get("ecdsaPrivateKey");
        String plaintext = new String(openBao().transitDecrypt("transit", REALM_KEYS_TRANSIT_KEY, ecCiphertext,
                ASSOCIATED_DATA), StandardCharsets.UTF_8);
        Map<String, String> hmac = new HashMap<>(storedConfig(addKey(keycloak0, KeyType.HMAC, Map.of())));
        hmac.put(SECRET_SIZE_FIELD, String.valueOf(Base64Url.decode(plaintext).length));

        int status0 = postCopy(keycloak0, "hmac-generated", hmac, "secret", ecCiphertext).statusCode();
        int status1 = postCopy(keycloak1, "hmac-generated", hmac, "secret", ecCiphertext).statusCode();
        Assertions.assertEquals(status0, status1);
    }

    @Test
    void encryptedRsaKeyWithoutCertificateIsRegenerated() throws Exception {
        // As in the built-in factory, a missing certificate makes the parent factory generate a new key pair.
        Map<String, String> source = new HashMap<>(storedConfig(addTestKey(keycloak0)));
        source.remove("certificate");

        HttpResponse<JsonNode> resp = postCopy(keycloak0, "rsa-generated", source, "privateKey",
                source.get("privateKey"));
        Assertions.assertEquals(201, resp.statusCode(), String.valueOf(resp.body()));
        Map<String, String> stored = storedConfig(ManagedRealm.createdId(resp));
        Assertions.assertTrue(stored.get("privateKey").startsWith(CIPHERTEXT_PREFIX), stored.toString());
        Assertions.assertNotEquals(source.get("privateKey"), stored.get("privateKey"));
        Assertions.assertTrue(stored.get("certificate").startsWith("MII"), stored.toString());
    }

    @Test
    void ciphertextIsBoundToPurposeButNotToRealm() {
        Map<String, String> stored = storedConfig(componentIdByName("rsa-generated"));
        BaoClient openBao = openBao();

        Assertions.assertDoesNotThrow(() -> openBao.transitDecrypt("transit", stored.get(TRANSIT_KEY_FIELD),
                stored.get("privateKey"), ASSOCIATED_DATA));
        BaoClient.BaoClientException e = Assertions.assertThrows(BaoClient.BaoClientException.class,
                () -> openBao.transitDecrypt("transit", stored.get(TRANSIT_KEY_FIELD), stored.get("privateKey"),
                        "keycloak-otp:v1".getBytes(StandardCharsets.UTF_8)));
        Assertions.assertEquals(400, e.getStatusCode());
    }

    @ParameterizedTest
    @EnumSource(KeyType.class)
    void keyMaterialIsStoredAsCiphertext(KeyType type) throws Exception {
        Metrics metrics = new Metrics(OPENBAO_METRICS_URL);
        String componentId = addKey(keycloak0, type, Map.of());
        Assertions.assertEquals(1, metrics.counterIncrement(REALM_KEYS_TRANSIT_CALLS), "one encrypt");

        Map<String, String> stored = storedConfig(componentId);
        Assertions.assertTrue(stored.get(type.sensitiveField).startsWith(CIPHERTEXT_PREFIX), stored.toString());
        Assertions.assertEquals("keycloak-realm-keys", stored.get(TRANSIT_KEY_FIELD));
        if (type.isSecretKey()) {
            Assertions.assertNotNull(stored.get(SECRET_SIZE_FIELD), "secret size stored for size change checks");
            Assertions.assertNotNull(stored.get("kid"), "kid stays cleartext");
        } else {
            Assertions.assertTrue(stored.get(type.publicField).startsWith("M"), "public part stays cleartext");
        }

        // Admin REST returns neither the key material nor the provider's own fields.
        JsonNode config = component(componentId).get("config");
        for (String field : List.of(type.sensitiveField, TRANSIT_KEY_FIELD, SECRET_SIZE_FIELD)) {
            Assertions.assertFalse(config.has(field), field);
        }

        // Neither the admin key listing nor JWKS decrypts the key.
        String kid = kidOf(componentId);
        HttpResponse<String> jwks = get(KEYCLOAK_1_URL, "/realms/" + realm.name() + "/protocol/openid-connect/certs");
        Assertions.assertEquals(200, jwks.statusCode());
        Assertions.assertEquals(!type.isSecretKey(), jwks.body().contains(kid), jwks.body());
        Assertions.assertEquals(1, metrics.counterIncrement(REALM_KEYS_TRANSIT_CALLS), "no calls after the encrypt");
    }

    static Stream<Arguments> keyTypesAndNodes() {
        return Stream.of(KeyType.values())
                .flatMap(type -> Stream.of(Arguments.of(type, 0, 1), Arguments.of(type, 1, 0)));
    }

    @ParameterizedTest(name = "{0}: created on keycloak-{1}, first used on keycloak-{2}")
    @MethodSource("keyTypesAndNodes")
    void keyIsDecryptedOncePerNode(KeyType type, int writer, int reader) throws Exception {
        warmUpDefaultKeys();
        Metrics metrics = new Metrics(OPENBAO_METRICS_URL);
        String kid = kidOf(addKey(admin(writer), type, Map.of()));
        Assertions.assertEquals(1, metrics.counterIncrement(REALM_KEYS_TRANSIT_CALLS), "one encrypt");

        for (int i = 0; i < 3; i++) {
            use(type, reader, kid);
        }
        Assertions.assertEquals(2, metrics.counterIncrement(REALM_KEYS_TRANSIT_CALLS), "one decrypt on reader");

        for (int i = 0; i < 3; i++) {
            use(type, writer, kid);
        }
        Assertions.assertEquals(3, metrics.counterIncrement(REALM_KEYS_TRANSIT_CALLS), "one decrypt on writer");
    }

    @ParameterizedTest
    @EnumSource(KeyType.class)
    void adminEditOfKeyTypeKeepsCiphertextWithoutTransitCalls(KeyType type) throws Exception {
        warmUpDefaultKeys();
        String componentId = addKey(keycloak0, type, Map.of());
        String kid = kidOf(componentId);
        use(type, 0, kid);
        use(type, 1, kid);
        Map<String, String> before = storedConfig(componentId);

        Metrics metrics = new Metrics(OPENBAO_METRICS_URL);
        updateComponent(keycloak0, componentId, "priority", "250");
        use(type, 0, kid);
        use(type, 1, kid);

        Map<String, String> after = storedConfig(componentId);
        Assertions.assertEquals("250", after.get("priority"));
        for (String field : List.of(type.sensitiveField, TRANSIT_KEY_FIELD, "kid", SECRET_SIZE_FIELD)) {
            Assertions.assertEquals(before.get(field), after.get(field), field);
        }
        Assertions.assertEquals(0, metrics.counterIncrement(REALM_KEYS_TRANSIT_CALLS));
    }

    @ParameterizedTest
    @EnumSource(KeyType.class)
    void sizeOrCurveChangeGeneratesNewEncryptedKey(KeyType type) throws Exception {
        String componentId = addKey(keycloak0, type, Map.of());
        String kidBefore = kidOf(componentId);
        Map<String, String> before = storedConfig(componentId);
        if (!type.isSecretKey()) {
            assertPrivateKeyMatchesPublishedKey(type, componentId);
        }
        Metrics metrics = new Metrics(OPENBAO_METRICS_URL);

        updateComponent(keycloak0, componentId, type.regenerateField, type.regenerateValue);

        Map<String, String> after = storedConfig(componentId);
        Assertions.assertNotEquals(kidBefore, kidOf(componentId));
        Assertions.assertNotEquals(before.get(type.sensitiveField), after.get(type.sensitiveField));
        Assertions.assertTrue(after.get(type.sensitiveField).startsWith(CIPHERTEXT_PREFIX), after.toString());
        if (type.isSecretKey()) {
            Assertions.assertEquals(type.regenerateValue, after.get(SECRET_SIZE_FIELD));
        }
        Assertions.assertEquals(1, metrics.counterIncrement(REALM_KEYS_TRANSIT_CALLS), "one encrypt");
        if (!type.isSecretKey()) {
            assertPrivateKeyMatchesPublishedKey(type, componentId);
        }
    }

    @ParameterizedTest
    @EnumSource(KeyType.class)
    void cleartextKeyOfKeyTypeIsUsedAndEncryptedByMigration(KeyType type) throws Exception {
        warmUpDefaultKeys();
        String componentId = addKey(keycloak0, type, Map.of());
        String kid = kidOf(componentId);

        // A key written before the provider was installed is cleartext and has none of the fields of this provider.
        Map<String, String> stored = storedConfig(componentId);
        String cleartext = new String(openBao().transitDecrypt("transit", stored.get(TRANSIT_KEY_FIELD),
                stored.get(type.sensitiveField), ASSOCIATED_DATA), StandardCharsets.UTF_8);
        sql("update component_config set value = " + literal(cleartext) + " where component_id = "
                + literal(componentId) + " and name = " + literal(type.sensitiveField));
        sql("delete from component_config where component_id = " + literal(componentId) + " and name in ("
                + literal(TRANSIT_KEY_FIELD) + ", " + literal(SECRET_SIZE_FIELD) + ")");
        clearRealmCache();

        // Cleartext keys are decoded as in built-in Keycloak, without calling Transit.
        Metrics metrics = new Metrics(OPENBAO_METRICS_URL);
        use(type, 0, kid);
        Assertions.assertEquals(0, metrics.counterIncrement(REALM_KEYS_TRANSIT_CALLS));

        // Migration rewrites the key through the provider, which encrypts it.
        HttpResponse<JsonNode> resp = keycloak0.sendRequest(realm.path("/secrets-provider-realm-keys/encrypt"),
                "POST");
        Assertions.assertEquals(200, resp.statusCode(), String.valueOf(resp.body()));
        Assertions.assertTrue(resp.body().get("updated").toString().contains("\"" + type.testKeyName() + "\""),
                resp.body().toString());

        use(type, 0, kid);
        Map<String, String> migrated = storedConfig(componentId);
        Assertions.assertTrue(migrated.get(type.sensitiveField).startsWith(CIPHERTEXT_PREFIX), migrated.toString());
        Assertions.assertEquals(type.isSecretKey(), migrated.containsKey(SECRET_SIZE_FIELD));
        Assertions.assertEquals(kid, kidOf(componentId), "same key after migration");
        Assertions.assertEquals(2, metrics.counterIncrement(REALM_KEYS_TRANSIT_CALLS), "one encrypt, one decrypt");
    }

    @ParameterizedTest
    @EnumSource(value = KeyType.class, names = { "RSA_ENC", "ECDH" })
    void requestObjectEncryptedToOtherKeyIsRejected(KeyType type) throws Exception {
        // Negative control for use(): a request object that the realm key cannot decrypt does not show the login page.
        String kid = kidOf(addKey(keycloak0, type, Map.of()));
        KeyPairGenerator generator = KeyPairGenerator.getInstance(type == KeyType.ECDH ? "EC" : "RSA");
        generator.initialize(type == KeyType.ECDH ? 256 : 2048); // same curve or key size as the realm key
        PublicKey otherKey = generator.generateKeyPair().getPublic();
        String algorithm = type == KeyType.ECDH ? "ECDH-ES" : "RSA-OAEP";
        HttpResponse<String> response = usage.sendEncryptedRequestObject(KEYCLOAK_0_URL, kid, algorithm, otherKey);
        Assertions.assertEquals(400, response.statusCode());
    }

    @Test
    void browserLoginMakesNoTransitCallsOnceKeysAreCached() throws Exception {
        // HS512 and AES keys are used on every browser login, so the per-node cache must cover them.
        UserRepresentation user = new UserRepresentation();
        user.setUsername("login-user");
        user.setEnabled(true);
        user.setEmail("login-user@example.com");
        user.setFirstName("Login");
        user.setLastName("User");
        CredentialRepresentation password = new CredentialRepresentation();
        password.setType(CredentialRepresentation.PASSWORD);
        password.setValue("login-password");
        password.setTemporary(false);
        user.setCredentials(List.of(password));
        realm.addUser(user);

        for (int node = 0; node < 2; node++) {
            usage.browserLogin(keycloakUrl(node), "login-user", "login-password"); // decrypts uncached keys
        }
        Metrics metrics = new Metrics(OPENBAO_METRICS_URL);
        for (int i = 0; i < 3; i++) {
            usage.browserLogin(KEYCLOAK_0_URL, "login-user", "login-password");
            usage.browserLogin(KEYCLOAK_1_URL, "login-user", "login-password");
        }
        Assertions.assertEquals(0, metrics.counterIncrement(REALM_KEYS_TRANSIT_CALLS));
    }

    @Test
    void ecdsaCertificateIsGeneratedBeforeEncryption() throws Exception {
        // The built-in provider generates the certificate in create(), which would need the private key.
        Metrics metrics = new Metrics(OPENBAO_METRICS_URL);
        String componentId = addKey(keycloak0, KeyType.ECDSA, Map.of("ecGenerateCertificate", "true"));
        Assertions.assertEquals(1, metrics.counterIncrement(REALM_KEYS_TRANSIT_CALLS), "one encrypt");

        Map<String, String> stored = storedConfig(componentId);
        X509Certificate certificate = (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(
                new ByteArrayInputStream(Base64.getDecoder().decode(stored.get("certificate"))));
        Assertions.assertArrayEquals(Base64.getDecoder().decode(stored.get("ecdsaPublicKey")),
                certificate.getPublicKey().getEncoded());

        String kid = kidOf(componentId);
        for (JsonNode key : Json.parse(get(KEYCLOAK_1_URL,
                "/realms/" + realm.name() + "/protocol/openid-connect/certs").body()).get("keys")) {
            if (kid.equals(key.get("kid").asText())) {
                Assertions.assertTrue(key.has("x5c"), key.toString());
            }
        }
        verifySignature(usage.accessToken(KEYCLOAK_1_URL, ES256_CLIENT), kid, publicKey(kid));
        Assertions.assertEquals(2, metrics.counterIncrement(REALM_KEYS_TRANSIT_CALLS), "one encrypt, one decrypt");
    }

    private static KeycloakRestClientExtension admin(int node) {
        return node == 0 ? keycloak0 : keycloak1;
    }

    /** The key becomes the active RS256 key. */
    private static String addTestKey(KeycloakRestClientExtension admin) {
        MultivaluedHashMap<String, String> config = new MultivaluedHashMap<>();
        config.putSingle("priority", "200");
        ComponentRepresentation key = new ComponentRepresentation();
        key.setName(TEST_KEY_NAME);
        key.setProviderId("rsa-generated");
        key.setProviderType("org.keycloak.keys.KeyProvider");
        key.setParentId(realm.id());
        key.setConfig(config);
        return realm.addComponent(admin, key);
    }

    /** The key becomes the active key of its algorithm. */
    private static String addKey(KeycloakRestClientExtension admin, KeyType type, Map<String, String> extraConfig) {
        MultivaluedHashMap<String, String> config = new MultivaluedHashMap<>();
        config.putSingle("priority", "200");
        type.config.forEach(config::putSingle);
        extraConfig.forEach(config::putSingle);
        ComponentRepresentation key = new ComponentRepresentation();
        key.setName(type.testKeyName());
        key.setProviderId(type.providerId);
        key.setProviderType("org.keycloak.keys.KeyProvider");
        key.setParentId(realm.id());
        key.setConfig(config);
        return realm.addComponent(admin, key);
    }

    /** Makes Keycloak use the key on the node. */
    private static void use(KeyType type, int node, String kid) throws Exception {
        String url = keycloakUrl(node);
        switch (type) {
            case RSA_ENC -> usage.encryptedRequestObject(url, kid, "RSA-OAEP", publicKey(kid));
            case ECDH -> usage.encryptedRequestObject(url, kid, "ECDH-ES", publicKey(kid));
            case HMAC -> Assertions.assertEquals(kid, usage.refreshToken(url));
            case AES -> Assertions.assertEquals(kid, usage.restartLogin(url));
            case ECDSA -> verifySignature(usage.accessToken(url, ES256_CLIENT), kid, publicKey(kid));
            case EDDSA -> verifySignature(usage.accessToken(url, EDDSA_CLIENT), kid, publicKey(kid));
        }
    }

    /**
     * Decrypts the default RS256, HS512 and AES keys of the realm on both nodes before a test counts Transit calls.
     * The cache does not expire, so later calls make no Transit calls.
     */
    private static void warmUpDefaultKeys() throws Exception {
        for (int node = 0; node < 2; node++) {
            usage.accessToken(keycloakUrl(node), RS256_CLIENT);
            usage.refreshToken(keycloakUrl(node));
            usage.restartLogin(keycloakUrl(node));
        }
    }

    private JsonNode keyComponents() {
        return keycloak0.sendRequest(realm.path("/components?parent=" + realm.id()
                + "&type=org.keycloak.keys.KeyProvider"), "GET").body();
    }

    private String componentIdByName(String name) {
        for (JsonNode component : keyComponents()) {
            if (name.equals(component.get("name").asText())) {
                return component.get("id").asText();
            }
        }
        throw new AssertionError("Key component " + name + " not found");
    }

    private static JsonNode component(String componentId) {
        return keycloak0.sendRequest(realm.path("/components/" + componentId), "GET").body();
    }

    private static void updateComponent(KeycloakRestClientExtension admin, String componentId, String name,
            String value) {
        ObjectNode component = (ObjectNode) component(componentId);
        ((ObjectNode) component.get("config")).set(name, Json.MAPPER.createArrayNode().add(value));
        HttpResponse<JsonNode> resp = admin.sendRequest(realm.path("/components/" + componentId), "PUT",
                component.toString());
        Assertions.assertEquals(204, resp.statusCode(), String.valueOf(resp.body()));
    }

    /** Only the first value of each name is kept. */
    private static Map<String, String> storedConfig(String componentId) {
        Map<String, String> config = new HashMap<>();
        for (String row : sql("select name, value from component_config where component_id = "
                + literal(componentId))) {
            String[] columns = row.split("\t", 2);
            config.putIfAbsent(columns[0], columns.length > 1 ? columns[1] : "");
        }
        return config;
    }

    private static String activeKid() {
        return keycloak0.sendRequest(realm.path("/keys"), "GET").body().get("active").get("RS256").asText();
    }

    private static JsonNode keyOf(String componentId) {
        for (JsonNode key : keycloak0.sendRequest(realm.path("/keys"), "GET").body().get("keys")) {
            if (componentId.equals(key.get("providerId").asText())) {
                return key;
            }
        }
        throw new AssertionError("no key for component " + componentId);
    }

    private static String kidOf(String componentId) {
        return keyOf(componentId).get("kid").asText();
    }

    /**
     * The providers do not check the decrypted private key against the published public key, so a stored pair that
     * does not match would only show up as tokens that fail validation. rsa-generated is covered by the token
     * signature checks instead.
     */
    private static void assertPrivateKeyMatchesPublishedKey(KeyType type, String componentId) throws Exception {
        Map<String, String> stored = storedConfig(componentId);
        String plaintext = new String(openBao().transitDecrypt("transit", REALM_KEYS_TRANSIT_KEY,
                stored.get(type.sensitiveField), ASSOCIATED_DATA), StandardCharsets.UTF_8);
        PublicKey publicKey = publicKey(kidOf(componentId));
        byte[] der = Base64.getMimeDecoder().decode(plaintext);
        if (publicKey.getAlgorithm().equals("RSA")) {
            der = pkcs1ToPkcs8(der);
        }
        PrivateKey privateKey = KeyFactory.getInstance(publicKey.getAlgorithm())
                .generatePrivate(new PKCS8EncodedKeySpec(der));
        String algorithm = switch (publicKey.getAlgorithm()) {
            case "RSA" -> "SHA256withRSA";
            case "EC" -> "SHA256withECDSA";
            default -> publicKey.getAlgorithm();
        };
        byte[] data = componentId.getBytes(StandardCharsets.UTF_8);
        Signature signer = Signature.getInstance(algorithm);
        signer.initSign(privateKey);
        signer.update(data);
        Signature verifier = Signature.getInstance(algorithm);
        verifier.initVerify(publicKey);
        verifier.update(data);
        Assertions.assertTrue(verifier.verify(signer.sign()), type + ": private key does not match published key");
    }

    /**
     * Admin REST create stores the given config, so a realm admin can supply any ciphertext. The copy of a usable
     * key is accepted; ciphertext that Transit rejects, or that does not decrypt to a key, is not.
     */
    private void assertOnlyUsableCiphertextIsAccepted(String providerId, String sensitiveField,
            String sourceComponentId) {
        Map<String, String> source = storedConfig(sourceComponentId);
        BaoClient openBao = openBao();
        byte[] keyMaterial = openBao.transitDecrypt("transit", REALM_KEYS_TRANSIT_KEY, source.get(sensitiveField),
                ASSOCIATED_DATA);
        Map<String, String> unusable = Map.of(
                "garbage", CIPHERTEXT_PREFIX + "Z2FyYmFnZQ==",
                "not a key", openBao.transitEncrypt("transit", REALM_KEYS_TRANSIT_KEY,
                        "AAAA".getBytes(StandardCharsets.UTF_8), ASSOCIATED_DATA),
                "OTP purpose", openBao.transitEncrypt("transit", REALM_KEYS_TRANSIT_KEY, keyMaterial,
                        "keycloak-otp:v1".getBytes(StandardCharsets.UTF_8)));

        unusable.forEach((label, ciphertext) -> {
            HttpResponse<JsonNode> resp = postCopy(providerId, source, sensitiveField, ciphertext);
            Assertions.assertEquals(400, resp.statusCode(), label + ": " + resp.body());
        });
        for (JsonNode component : keyComponents()) {
            Assertions.assertNotEquals("crafted-" + providerId, component.get("name").asText(), "stored");
        }

        HttpResponse<JsonNode> copy = postCopy(providerId, source, sensitiveField, source.get(sensitiveField));
        Assertions.assertEquals(201, copy.statusCode(), String.valueOf(copy.body()));
    }

    /** Creates a component with the stored config of another one. A created component is deleted after the test. */
    private static HttpResponse<JsonNode> postCopy(String providerId, Map<String, String> source,
            String sensitiveField, String ciphertext) {
        return postCopy(keycloak0, providerId, source, sensitiveField, ciphertext);
    }

    private static HttpResponse<JsonNode> postCopy(KeycloakRestClientExtension node, String providerId,
            Map<String, String> source, String sensitiveField, String ciphertext) {
        MultivaluedHashMap<String, String> config = new MultivaluedHashMap<>();
        source.forEach(config::putSingle);
        config.putSingle(sensitiveField, ciphertext);
        ComponentRepresentation key = new ComponentRepresentation();
        key.setName("crafted-" + providerId);
        key.setProviderId(providerId);
        key.setProviderType("org.keycloak.keys.KeyProvider");
        key.setParentId(realm.id());
        key.setConfig(config);
        HttpResponse<JsonNode> resp = node.sendRequest(realm.path("/components"), "POST", Json.toJson(key));
        if (resp.statusCode() == 201) {
            String componentId = ManagedRealm.createdId(resp);
            realm.cleanup(() -> keycloak0.sendRequest(realm.path("/components/" + componentId), "DELETE"));
        }
        return resp;
    }

    /** Keycloak stores RSA private keys as PKCS#1, which the JDK KeyFactory does not read. */
    private static byte[] pkcs1ToPkcs8(byte[] pkcs1) {
        byte[] versionAndAlgorithm = { 0x02, 0x01, 0x00, 0x30, 0x0d, 0x06, 0x09, 0x2a, (byte) 0x86, 0x48,
                (byte) 0x86, (byte) 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00 };
        byte[] octetString = derElement(0x04, pkcs1);
        byte[] content = new byte[versionAndAlgorithm.length + octetString.length];
        System.arraycopy(versionAndAlgorithm, 0, content, 0, versionAndAlgorithm.length);
        System.arraycopy(octetString, 0, content, versionAndAlgorithm.length, octetString.length);
        return derElement(0x30, content);
    }

    private static byte[] derElement(int tag, byte[] content) {
        int length = content.length;
        byte[] header = length < 0x80 ? new byte[] { (byte) tag, (byte) length }
                : length < 0x100 ? new byte[] { (byte) tag, (byte) 0x81, (byte) length }
                : new byte[] { (byte) tag, (byte) 0x82, (byte) (length >> 8), (byte) length };
        byte[] element = new byte[header.length + length];
        System.arraycopy(header, 0, element, 0, header.length);
        System.arraycopy(content, 0, element, header.length, length);
        return element;
    }

    private static PublicKey publicKey(String kid) throws Exception {
        for (JsonNode key : keycloak0.sendRequest(realm.path("/keys"), "GET").body().get("keys")) {
            if (kid.equals(key.get("kid").asText())) {
                String algorithm = switch (key.get("type").asText()) {
                    case "OKP" -> "EdDSA";
                    default -> key.get("type").asText(); // RSA, EC
                };
                return KeyFactory.getInstance(algorithm).generatePublic(
                        new X509EncodedKeySpec(Base64.getDecoder().decode(key.get("publicKey").asText())));
            }
        }
        throw new AssertionError("no public key for kid " + kid);
    }

    private static void clearRealmCache() {
        for (KeycloakRestClientExtension keycloak : List.of(keycloak0, keycloak1)) {
            HttpResponse<JsonNode> resp = keycloak.sendRequest(realm.path("/clear-realm-cache"), "POST");
            Assertions.assertEquals(204, resp.statusCode());
        }
    }

    private static String clientCredentialsToken(String baseUrl) throws Exception {
        return usage.accessToken(baseUrl, RS256_CLIENT);
    }

    private static HttpResponse<String> get(String baseUrl, String path) throws Exception {
        return HTTP.send(HttpRequest.newBuilder(URI.create(baseUrl + path)).build(),
                HttpResponse.BodyHandlers.ofString());
    }

    private static BaoClient openBao() {
        return new BaoClient(URI.create(OPENBAO_URL)).withToken(TestEnvironment.openBaoRootToken());
    }
}
