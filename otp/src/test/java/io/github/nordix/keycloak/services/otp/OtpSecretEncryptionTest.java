package io.github.nordix.keycloak.services.otp;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.admin.client.CreatedResponseUtil;
import org.keycloak.admin.client.Keycloak;
import org.keycloak.models.utils.HmacOTP;
import org.keycloak.models.utils.TimeBasedOTP;
import org.keycloak.representations.idm.ClientRepresentation;
import org.keycloak.representations.idm.CredentialRepresentation;
import org.keycloak.representations.idm.RealmRepresentation;
import org.keycloak.representations.idm.UserRepresentation;
import org.keycloak.testframework.annotations.InjectAdminClient;
import org.keycloak.testframework.annotations.KeycloakIntegrationTest;
import org.keycloak.testframework.remote.runonserver.InjectRunOnServer;
import org.keycloak.testframework.remote.runonserver.RunOnServerClient;

import com.fasterxml.jackson.databind.ObjectMapper;

/**
 * OTP secrets stored encrypted with seed-derived keys (decision Q14), checked through admin REST user creation
 * (provider createCredential) and direct grant login (provider isValid).
 */
@KeycloakIntegrationTest(config = OtpServerConfig.class)
public class OtpSecretEncryptionTest {

    private static final String REALM = "otp-enc";
    private static final String CLIENT_ID = "otp-cli";
    private static final String KEYCLOAK_URL = "http://localhost:8080";

    private static final HttpClient HTTP = HttpClient.newHttpClient();
    private static final ObjectMapper MAPPER = new ObjectMapper();

    @InjectRunOnServer(permittedPackages = "io.github.nordix.keycloak.services.otp")
    RunOnServerClient runOnServer;

    @InjectAdminClient
    Keycloak adminClient;

    @BeforeEach
    public void createRealm() {
        ClientRepresentation client = new ClientRepresentation();
        client.setClientId(CLIENT_ID);
        client.setPublicClient(true);
        client.setDirectAccessGrantsEnabled(true);

        RealmRepresentation rep = new RealmRepresentation();
        rep.setRealm(REALM);
        rep.setEnabled(true);
        rep.setClients(List.of(client));
        adminClient.realms().create(rep);
        runOnServer.run(OtpServerSide.resetSeeds());
    }

    @AfterEach
    public void removeRealm() {
        adminClient.realm(REALM).remove();
    }

    @Test
    public void storesEncryptedSecretAndLoginWorks() throws Exception {
        createUser("alice", totp("alice-otp-secret-1234"));

        String stored = storedValue("alice");
        Assertions.assertTrue(stored.startsWith(OtpSecretProtection.PREFIX), stored);
        Assertions.assertFalse(stored.contains("alice-otp-secret-1234"), stored);
        Assertions.assertEquals("1,0", transitCalls(), "new seed wrapped once, no decrypt (seed cached at encrypt)");

        Assertions.assertEquals(200, login("alice", totpCode("alice-otp-secret-1234")));
        Assertions.assertNotEquals(200, login("alice", "000000"));
    }

    @Test
    public void seedSharedUntilMaxUsesThenReplaced() throws Exception {
        createUser("user1", totp("secret-of-u1-123456"));
        createUser("user2", totp("secret-of-u2-123456"));
        createUser("user3", totp("secret-of-u3-123456"));

        Assertions.assertEquals(2, OtpServerConfig.SEED_MAX_USES);
        Assertions.assertEquals(wrappedSeed("user1"), wrappedSeed("user2"));
        Assertions.assertNotEquals(wrappedSeed("user1"), wrappedSeed("user3"));
        Assertions.assertEquals("2,0", transitCalls());
    }

    @Test
    public void oneTransitDecryptPerSeed() throws Exception {
        createUser("user1", totp("secret-of-u1-123456"));
        createUser("user2", totp("secret-of-u2-123456"));
        runOnServer.run(OtpServerSide.clearSeedCache());

        Assertions.assertEquals(200, login("user1", totpCode("secret-of-u1-123456")));
        Assertions.assertEquals(200, login("user2", totpCode("secret-of-u2-123456")));
        Assertions.assertEquals("1,1", transitCalls(), "both users share one seed: one decrypt");
    }

    @Test
    public void hotpCounterUpdateKeepsCiphertext() throws Exception {
        String secret = "hotp-secret-of-bob-1";
        createUser("bob", hotp(secret));
        String before = storedValue("bob");

        Assertions.assertEquals(200, login("bob", new HmacOTP(6, "HmacSHA1", 1).generateHOTP(bytes(secret), 0)));

        Assertions.assertEquals(before, storedValue("bob"), "secretData rewritten unchanged");
        Assertions.assertEquals(1, MAPPER.readTree(runOnServer.fetchString(
                OtpServerSide.storedCredentialData(REALM, "bob"))).get("counter").asInt());
    }

    @Test
    public void encryptedValueIsStoredUnchanged() throws Exception {
        // Like a realm import of an export: the credential arrives with ciphertext.
        createUser("alice", totp("alice-otp-secret-1234"));
        String exported = storedValue("alice");

        CredentialRepresentation copy = totp("unused");
        copy.setSecretData(MAPPER.writeValueAsString(Map.of("value", exported)));
        createUser("alice2", copy);

        Assertions.assertEquals(exported, storedValue("alice2"));
        Assertions.assertEquals(200, login("alice2", totpCode("alice-otp-secret-1234")));
    }

    @Test
    public void cleartextCredentialStillWorks() throws Exception {
        createUser("legacy", null);
        runOnServer.run(OtpServerSide.createCleartextTotp(REALM, "legacy", "legacy-otp-secret-12"));

        Assertions.assertEquals("legacy-otp-secret-12", storedValue("legacy"));
        Assertions.assertEquals(200, login("legacy", totpCode("legacy-otp-secret-12")));
        Assertions.assertEquals("0,0", transitCalls());
    }

    @Test
    public void base32EncodedSecretWorks() throws Exception {
        // secretEncoding BASE32: the encrypted value is the BASE32 text, decoded after decrypting.
        String base32 = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
        CredentialRepresentation cred = totp(base32);
        cred.setCredentialData("{\"subType\":\"totp\",\"digits\":6,\"period\":30,\"algorithm\":\"HmacSHA1\","
                + "\"counter\":0,\"secretEncoding\":\"BASE32\"}");
        createUser("carol", cred);

        Assertions.assertTrue(storedValue("carol").startsWith(OtpSecretProtection.PREFIX));
        Assertions.assertEquals(200, login("carol", new TimeBasedOTP("HmacSHA1", 6, 30, 1)
                .generateTOTP(org.keycloak.models.utils.Base32.decode(base32))));
    }

    // ---- helpers ----

    private void createUser(String username, CredentialRepresentation otp) {
        CredentialRepresentation password = new CredentialRepresentation();
        password.setType(CredentialRepresentation.PASSWORD);
        password.setValue(username);
        password.setTemporary(false);

        UserRepresentation user = new UserRepresentation();
        user.setUsername(username);
        user.setEnabled(true);
        user.setEmail(username + "@example.com");
        user.setFirstName(username);
        user.setLastName("Test");
        user.setCredentials(otp == null ? List.of(password) : List.of(password, otp));
        CreatedResponseUtil.getCreatedId(adminClient.realm(REALM).users().create(user));
    }

    private static CredentialRepresentation totp(String secret) throws Exception {
        CredentialRepresentation cred = new CredentialRepresentation();
        cred.setType("otp");
        cred.setUserLabel("phone");
        cred.setSecretData(MAPPER.writeValueAsString(Map.of("value", secret)));
        cred.setCredentialData("{\"subType\":\"totp\",\"digits\":6,\"period\":30,\"algorithm\":\"HmacSHA1\",\"counter\":0}");
        return cred;
    }

    private static CredentialRepresentation hotp(String secret) throws Exception {
        CredentialRepresentation cred = totp(secret);
        cred.setCredentialData("{\"subType\":\"hotp\",\"digits\":6,\"period\":0,\"algorithm\":\"HmacSHA1\",\"counter\":0}");
        return cred;
    }

    private static String totpCode(String secret) {
        return new TimeBasedOTP("HmacSHA1", 6, 30, 1).generateTOTP(bytes(secret));
    }

    private static byte[] bytes(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    private String storedValue(String username) throws Exception {
        return MAPPER.readTree(runOnServer.fetchString(OtpServerSide.storedSecretData(REALM, username)))
                .get("value").asText();
    }

    /** Wrapped seed part of an encrypted value: prefix|transitKey|wrappedSeed|salt|ciphertext. */
    private String wrappedSeed(String username) throws Exception {
        return storedValue(username).substring(OtpSecretProtection.PREFIX.length()).split("\\|")[1];
    }

    private String transitCalls() {
        return runOnServer.fetchString(OtpServerSide.transitCalls());
    }

    /** Direct grant with password + OTP code; returns the HTTP status. */
    private int login(String username, String code) throws Exception {
        Map<String, String> form = Map.of("grant_type", "password", "client_id", CLIENT_ID,
                "username", username, "password", username, "totp", code);
        String body = form.entrySet().stream()
                .map(e -> e.getKey() + "=" + URLEncoder.encode(e.getValue(), StandardCharsets.UTF_8))
                .collect(Collectors.joining("&"));
        HttpRequest request = HttpRequest.newBuilder(
                URI.create(KEYCLOAK_URL + "/realms/" + REALM + "/protocol/openid-connect/token"))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(body))
                .build();
        return HTTP.send(request, HttpResponse.BodyHandlers.ofString()).statusCode();
    }
}
