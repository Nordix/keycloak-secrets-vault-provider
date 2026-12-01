package io.github.nordix.keycloak.services.keys;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.TokenVerifier;
import org.keycloak.admin.client.Keycloak;
import org.keycloak.admin.client.resource.RealmResource;
import org.keycloak.common.util.PemUtils;
import org.keycloak.keys.Attributes;
import org.keycloak.representations.AccessToken;
import org.keycloak.representations.idm.ClientRepresentation;
import org.keycloak.representations.idm.ComponentRepresentation;
import org.keycloak.representations.idm.KeysMetadataRepresentation.KeyMetadataRepresentation;
import org.keycloak.representations.idm.RealmRepresentation;
import org.keycloak.testframework.annotations.InjectAdminClient;
import org.keycloak.testframework.annotations.KeycloakIntegrationTest;
import org.keycloak.testframework.remote.runonserver.InjectRunOnServer;
import org.keycloak.testframework.remote.runonserver.RunOnServerClient;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

/**
 * T1: rsa-generated private key stored as Transit ciphertext, decrypted lazily, dual-read of cleartext.
 * Prints Transit call counts and latencies ("=== T1" lines).
 */
@KeycloakIntegrationTest(config = TransitServerConfig.class)
public class RsaKeyTransitEncryptionTest {

    private static final String REALM = "t1-rsa";
    private static final String CLIENT_ID = "t1-client";
    private static final String CLIENT_SECRET = "t1-secret";
    private static final String KEYCLOAK_URL = "http://localhost:8080";
    private static final String CIPHERTEXT_PREFIX = "vault:v1:";

    private static final HttpClient HTTP = HttpClient.newHttpClient();
    private static final ObjectMapper MAPPER = new ObjectMapper();

    @InjectRunOnServer(permittedPackages = "io.github.nordix.keycloak.services.keys")
    RunOnServerClient runOnServer;

    @InjectAdminClient
    Keycloak adminClient;

    @BeforeEach
    public void createRealm() {
        ClientRepresentation client = new ClientRepresentation();
        client.setClientId(CLIENT_ID);
        client.setSecret(CLIENT_SECRET);
        client.setPublicClient(false);
        client.setServiceAccountsEnabled(true);
        client.setStandardFlowEnabled(false);

        RealmRepresentation rep = new RealmRepresentation();
        rep.setRealm(REALM);
        rep.setEnabled(true);
        rep.setClients(List.of(client));
        resetStats();
        adminClient.realms().create(rep);
        System.out.println("=== T1 realm create: " + stats());
    }

    @AfterEach
    public void removeRealm() {
        adminClient.realm(REALM).remove();
    }

    @Test
    public void newRealmStoresPrivateKeyAsCiphertext() {
        Map<String, String> config = rsaConfig();
        String realmId = realm().toRepresentation().getId();

        Assertions.assertTrue(config.get(Attributes.PRIVATE_KEY_KEY).startsWith(CIPHERTEXT_PREFIX), config.toString());
        Assertions.assertEquals("realm-keys-" + realmId, config.get(TransitKeyProtection.TRANSIT_KEY_FIELD));
        Assertions.assertTrue(config.get(Attributes.CERTIFICATE_KEY).startsWith("MII"), "certificate stays cleartext");
        System.out.println("=== T1 stored privateKey length=" + config.get(Attributes.PRIVATE_KEY_KEY).length()
                + " prefix=" + config.get(Attributes.PRIVATE_KEY_KEY).substring(0, 12));

        // Admin REST never returns the stored fields.
        ComponentRepresentation rep = realm().components().component(rsaComponentId()).toRepresentation();
        Assertions.assertFalse(rep.getConfig().containsKey(Attributes.PRIVATE_KEY_KEY));
        Assertions.assertFalse(rep.getConfig().containsKey(TransitKeyProtection.TRANSIT_KEY_FIELD));

        // Other key types are not protected yet in this PoC stage.
        Assertions.assertFalse(componentConfig("hmac-generated").get(Attributes.SECRET_KEY).startsWith(CIPHERTEXT_PREFIX));
    }

    @Test
    public void tokensAreSignedWithDecryptedKeyAndVerifyWithPublicKey() throws Exception {
        String activeKid = realm().keys().getKeyMetadata().getActive().get("RS256");

        // JWKS and key listing need only the public part: no Transit call.
        resetStats();
        HttpResponse<String> jwks = get("/realms/" + REALM + "/protocol/openid-connect/certs");
        Assertions.assertEquals(200, jwks.statusCode());
        Assertions.assertTrue(jwks.body().contains(activeKid));
        Assertions.assertEquals(0, decrypts(), "JWKS must not decrypt");

        // First signature decrypts once, later ones use the cached key.
        clearDecryptCache();
        resetStats();
        String token = clientCredentialsToken();
        String firstStats = stats();
        for (int i = 0; i < 5; i++) {
            clientCredentialsToken();
        }
        System.out.println("=== T1 first token: " + firstStats + " | after 6 tokens: " + stats());
        Assertions.assertEquals(1, decrypts());

        TokenVerifier<AccessToken> verifier = TokenVerifier.create(token, AccessToken.class);
        Assertions.assertEquals(activeKid, verifier.getHeader().getKeyId());
        verifier.publicKey(PemUtils.decodePublicKey(activeKey("RS256").getPublicKey())).verify();
    }

    @Test
    public void adminEditKeepsCiphertextAndDoesNotCallTransit() throws Exception {
        clientCredentialsToken(); // warm: key decrypted and cached
        Map<String, String> before = rsaConfig();
        String kidBefore = realm().keys().getKeyMetadata().getActive().get("RS256");

        resetStats();
        ComponentRepresentation rep = realm().components().component(rsaComponentId()).toRepresentation();
        rep.getConfig().putSingle(Attributes.PRIORITY_KEY, "150");
        realm().components().component(rep.getId()).update(rep);
        String afterEdit = stats();

        // Edit invalidates the realm cache (Keycloak's decoded key note is dropped); our cache survives.
        String token = clientCredentialsToken();
        System.out.println("=== T1 priority edit: " + afterEdit + " | next token: " + stats());

        Map<String, String> after = rsaConfig();
        Assertions.assertEquals(before.get(Attributes.PRIVATE_KEY_KEY), after.get(Attributes.PRIVATE_KEY_KEY));
        Assertions.assertEquals(before.get(TransitKeyProtection.TRANSIT_KEY_FIELD),
                after.get(TransitKeyProtection.TRANSIT_KEY_FIELD));
        Assertions.assertEquals("150", after.get(Attributes.PRIORITY_KEY));
        Assertions.assertEquals(kidBefore, TokenVerifier.create(token, AccessToken.class).getHeader().getKeyId());
        Assertions.assertEquals(0, encrypts() + decrypts());
    }

    @Test
    public void keySizeChangeGeneratesNewEncryptedKey() throws Exception {
        String kidBefore = realm().keys().getKeyMetadata().getActive().get("RS256");

        resetStats();
        ComponentRepresentation rep = realm().components().component(rsaComponentId()).toRepresentation();
        rep.getConfig().putSingle(Attributes.KEY_SIZE_KEY, "3072");
        realm().components().component(rep.getId()).update(rep);
        String token = clientCredentialsToken();
        System.out.println("=== T1 keySize 3072: " + stats() + " privateKey length="
                + rsaConfig().get(Attributes.PRIVATE_KEY_KEY).length());

        String kidAfter = realm().keys().getKeyMetadata().getActive().get("RS256");
        Assertions.assertNotEquals(kidBefore, kidAfter);
        Assertions.assertTrue(rsaConfig().get(Attributes.PRIVATE_KEY_KEY).startsWith(CIPHERTEXT_PREFIX));
        Assertions.assertEquals(kidAfter, TokenVerifier.create(token, AccessToken.class).getHeader().getKeyId());
        Assertions.assertEquals(1, encrypts());
        Assertions.assertEquals(1, decrypts());
    }

    @Test
    public void cleartextKeyIsReadAndEncryptedByMigration() throws Exception {
        String kid = realm().keys().getKeyMetadata().getActive().get("RS256");

        // Simulate a key written before the provider was installed: cleartext PEM in the DB, no Transit key field.
        String componentId = rsaComponentId();
        runOnServer.run(TransitServerSide.writeCleartextKey(REALM, componentId));
        realm().clearRealmCache();
        Assertions.assertTrue(rsaConfig().get(Attributes.PRIVATE_KEY_KEY).startsWith("MII"));

        // Dual-read: stock decoding, no Transit call, same kid.
        resetStats();
        String token = clientCredentialsToken();
        Assertions.assertEquals(kid, TokenVerifier.create(token, AccessToken.class).getHeader().getKeyId());
        Assertions.assertEquals(0, encrypts() + decrypts());

        // Migration rewrites the component through validateConfiguration, which encrypts.
        resetStats();
        String updated = runOnServer.fetchString(TransitServerSide.encryptRealm(REALM));
        token = clientCredentialsToken();
        System.out.println("=== T1 migration updated=[" + updated + "]: " + stats());

        Assertions.assertTrue(rsaConfig().get(Attributes.PRIVATE_KEY_KEY).startsWith(CIPHERTEXT_PREFIX));
        Assertions.assertEquals(kid, TokenVerifier.create(token, AccessToken.class).getHeader().getKeyId());
        Assertions.assertEquals(1, decrypts());
    }

    @Test
    public void ciphertextIsNotBoundToRealmOrKid() {
        // Decision Q13 revised: constant associated data, so realm import with new IDs still decrypts.
        String realmId = realm().toRepresentation().getId();
        String kid = realm().keys().getKeyMetadata().getActive().get("RS256");
        Map<String, String> config = rsaConfig();
        String transitKey = config.get(TransitKeyProtection.TRANSIT_KEY_FIELD);
        String ciphertext = config.get(Attributes.PRIVATE_KEY_KEY);

        Assertions.assertEquals("ok", tryDecrypt(transitKey, realmId, kid, ciphertext));
        Assertions.assertEquals("ok", tryDecrypt(transitKey, "other-realm-id", kid, ciphertext));
        Assertions.assertEquals("ok", tryDecrypt(transitKey, realmId, "other-kid", ciphertext));
    }

    // ---- helpers (server side code lives in TransitServerSide) ----

    private RealmResource realm() {
        return adminClient.realm(REALM);
    }

    private String rsaComponentId() {
        return runOnServer.fetchString(TransitServerSide.componentId(REALM, "rsa-generated"));
    }

    private Map<String, String> rsaConfig() {
        return componentConfig("rsa-generated");
    }

    @SuppressWarnings("unchecked")
    private Map<String, String> componentConfig(String providerId) {
        return runOnServer.fetch(TransitServerSide.componentConfig(REALM, providerId), Map.class);
    }

    private KeyMetadataRepresentation activeKey(String algorithm) {
        String kid = realm().keys().getKeyMetadata().getActive().get(algorithm);
        return realm().keys().getKeyMetadata().getKeys().stream()
                .filter(k -> kid.equals(k.getKid())).findFirst().orElseThrow();
    }

    private String tryDecrypt(String transitKey, String realmId, String kid, String ciphertext) {
        return runOnServer.fetchString(TransitServerSide.tryDecrypt(transitKey, realmId, kid, ciphertext));
    }

    private void resetStats() {
        runOnServer.run(TransitServerSide.resetStats());
    }

    private void clearDecryptCache() {
        runOnServer.run(TransitServerSide.clearDecryptCache());
    }

    private String stats() {
        return runOnServer.fetchString(TransitServerSide.stats());
    }

    private long encrypts() {
        return Long.parseLong(runOnServer.fetchString(TransitServerSide.encrypts()));
    }

    private long decrypts() {
        return Long.parseLong(runOnServer.fetchString(TransitServerSide.decrypts()));
    }

    private String clientCredentialsToken() throws Exception {
        HttpRequest request = HttpRequest.newBuilder(
                URI.create(KEYCLOAK_URL + "/realms/" + REALM + "/protocol/openid-connect/token"))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString("grant_type=client_credentials&client_id=" + CLIENT_ID
                        + "&client_secret=" + CLIENT_SECRET))
                .build();
        HttpResponse<String> response = HTTP.send(request, HttpResponse.BodyHandlers.ofString());
        Assertions.assertEquals(200, response.statusCode(), response.body());
        JsonNode body = MAPPER.readTree(response.body());
        return body.get("access_token").asText();
    }

    private HttpResponse<String> get(String path) throws Exception {
        return HTTP.send(HttpRequest.newBuilder(URI.create(KEYCLOAK_URL + path)).build(),
                HttpResponse.BodyHandlers.ofString());
    }
}
