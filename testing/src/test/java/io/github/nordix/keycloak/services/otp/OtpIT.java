/**
 * Copyright (c) 2025 OpenInfra Foundation Europe and others.
 *
 * All rights reserved. This program and the accompanying materials
 * are made available under the terms of the Apache License, Version 2.0
 * which accompanies this distribution, and is available at
 * http://www.apache.org/licenses/LICENSE-2.0
 */

package io.github.nordix.keycloak.services.otp;

import static io.github.nordix.environment.TestEnvironment.KEYCLOAK_0_URL;
import static io.github.nordix.environment.TestEnvironment.KEYCLOAK_1_URL;
import static io.github.nordix.environment.TestEnvironment.OPENBAO_METRICS_URL;
import static io.github.nordix.environment.TestEnvironment.OTP_TRANSIT_CALLS;
import static io.github.nordix.environment.TestEnvironment.keycloakUrl;
import static io.github.nordix.environment.TestEnvironment.literal;
import static io.github.nordix.environment.TestEnvironment.sql;
import static io.github.nordix.keycloak.services.otp.OtpSupport.HOTP_DATA;
import static io.github.nordix.keycloak.services.otp.OtpSupport.PREFIX;
import static io.github.nordix.keycloak.services.otp.OtpSupport.TOTP_DATA;
import static io.github.nordix.keycloak.services.otp.OtpSupport.bytes;
import static io.github.nordix.keycloak.services.otp.OtpSupport.createUser;
import static io.github.nordix.keycloak.services.otp.OtpSupport.login;
import static io.github.nordix.keycloak.services.otp.OtpSupport.otpCredential;
import static io.github.nordix.keycloak.services.otp.OtpSupport.storedColumn;
import static io.github.nordix.keycloak.services.otp.OtpSupport.storedValue;
import static io.github.nordix.keycloak.services.otp.OtpSupport.totpCode;
import static io.github.nordix.keycloak.services.otp.OtpSupport.user;

import java.net.http.HttpResponse;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.keycloak.models.utils.Base32;
import org.keycloak.models.utils.HmacOTP;
import org.keycloak.models.utils.TimeBasedOTP;

import com.fasterxml.jackson.databind.JsonNode;

import io.github.nordix.junit.Json;
import io.github.nordix.junit.KeycloakRestClientExtension;
import io.github.nordix.junit.LoggingExtension;
import io.github.nordix.junit.ManagedRealm;
import io.github.nordix.junit.Metrics;

/**
 * Credentials are created through the admin REST API, which calls createCredential of the provider. They are used
 * with direct grant logins, which call isValid.
 *
 * Seed creation and caching depend on provider state that only a new realm resets, so they are tested in
 * {@link OtpSeedIT}.
 */
@ExtendWith(LoggingExtension.class)
class OtpIT {

    private static final String CIPHERTEXT_GARBAGE = "vault:v1:Z2FyYmFnZQ==";

    @RegisterExtension
    private static final KeycloakRestClientExtension keycloak0 = new KeycloakRestClientExtension(KEYCLOAK_0_URL);

    @RegisterExtension
    private static final KeycloakRestClientExtension keycloak1 = new KeycloakRestClientExtension(KEYCLOAK_1_URL);

    @RegisterExtension
    private static final ManagedRealm realm = new ManagedRealm(keycloak0, () -> OtpSupport.realmConfig("otp-it"));

    @Test
    void providerReplacesBuiltInFactory() {
        // Only the factory that Keycloak selected for the provider ID is listed. The built-in factory has order 0.
        JsonNode providers = keycloak0.sendRequest("/admin/serverinfo", "GET").body()
                .get("providers").get("credential").get("providers");
        Assertions.assertEquals(1, providers.get("keycloak-otp").get("order").asInt());
    }

    @ParameterizedTest(name = "created on keycloak-{0}, login on keycloak-{1}")
    @CsvSource({ "0, 1", "1, 0" })
    void storesEncryptedSecretAndLoginWorksOnOtherNode(int writer, int reader) throws Exception {
        createUser(realm, admin(writer), "alice", otpCredential("alice-otp-secret-1234", TOTP_DATA));

        String stored = storedValue(realm, "alice");
        Assertions.assertTrue(stored.startsWith(PREFIX + "keycloak-otp|"), stored);
        Assertions.assertFalse(stored.contains("alice-otp-secret-1234"), stored);

        Assertions.assertEquals(200, login(keycloakUrl(reader), realm, "alice", totpCode("alice-otp-secret-1234")));
        realm.awaitEvent("LOGIN", e -> "otp-client".equals(e.path("clientId").asText()));
    }

    @Test
    void wrongCodeIsRejectedAsInvalidCredentials() throws Exception {
        String userId = createUser(realm, keycloak0, "alice", otpCredential("alice-otp-secret-1234", TOTP_DATA));

        Assertions.assertEquals(400, login(KEYCLOAK_0_URL, realm, "alice", "000000"));

        // A wrong code is a normal login failure, not a server error from decryption.
        JsonNode event = realm.awaitEvent("LOGIN_ERROR", e -> userId.equals(e.path("userId").asText()));
        Assertions.assertEquals("invalid_user_credentials", event.get("error").asText(), event.toString());
    }

    @Test
    void hotpCounterUpdateKeepsCiphertext() throws Exception {
        String secret = "hotp-secret-of-bob-1";
        createUser(realm, keycloak0, "bob", otpCredential(secret, HOTP_DATA));
        String before = storedValue(realm, "bob");

        String code = new HmacOTP(6, "HmacSHA1", 1).generateHOTP(bytes(secret), 0);
        Assertions.assertEquals(200, login(KEYCLOAK_0_URL, realm, "bob", code));

        Assertions.assertEquals(before, storedValue(realm, "bob"), "secret data rewritten unchanged");
        Assertions.assertEquals(1, Json.parse(storedColumn(realm, "bob", "credential_data")).get("counter").asInt());
    }

    @Test
    void encryptedValueIsStoredUnchanged() throws Exception {
        // Importing a realm export also creates credentials whose value is already ciphertext.
        createUser(realm, keycloak0, "alice", otpCredential("alice-otp-secret-1234", TOTP_DATA));
        String exported = storedValue(realm, "alice");

        createUser(realm, keycloak0, "alice2", otpCredential(exported, TOTP_DATA));

        Assertions.assertEquals(exported, storedValue(realm, "alice2"));
        Assertions.assertEquals(200, login(KEYCLOAK_0_URL, realm, "alice2", totpCode("alice-otp-secret-1234")));
    }

    @Test
    void unusableEncryptedValueIsRejected() throws Exception {
        // Admin REST and realm import pass an encrypted value as is, so the provider decrypts it before storing.
        createUser(realm, keycloak0, "alice", otpCredential("alice-otp-secret-1234", TOTP_DATA));
        String[] parts = storedValue(realm, "alice").substring(PREFIX.length()).split("\\|");
        String nonce = parts[3];
        String otherNonce = nonce.substring(0, 5) + (nonce.charAt(5) == 'A' ? 'B' : 'A') + nonce.substring(6);
        Map<String, String> unusable = Map.of(
                "seed rejected by Transit", PREFIX + String.join("|", parts[0], CIPHERTEXT_GARBAGE, parts[2],
                        parts[3]),
                "tampered nonce", PREFIX + String.join("|", parts[0], parts[1], parts[2], otherNonce),
                "missing fields", PREFIX + String.join("|", parts[0], parts[1]));

        unusable.forEach((label, value) -> {
            HttpResponse<JsonNode> resp = keycloak0.sendRequest(realm.path("/users"), "POST",
                    Json.toJson(user("mallory", otpCredential(value, TOTP_DATA))));
            if (resp.statusCode() == 201) {
                String userId = ManagedRealm.createdId(resp);
                realm.cleanup(() -> keycloak0.sendRequest(realm.path("/users/" + userId), "DELETE"));
            }
            Assertions.assertEquals(400, resp.statusCode(), label + ": " + resp.body());
            JsonNode users = keycloak0.sendRequest(realm.path("/users?exact=true&username=mallory"), "GET").body();
            Assertions.assertEquals(0, users.size(), label + ": user created");
        });
    }

    @Test
    void cleartextCredentialStillWorks() throws Exception {
        // A credential written before the provider was installed has a cleartext value in the database.
        String userId = createUser(realm, keycloak0, "legacy", null);
        sql("insert into credential (id, type, user_id, created_date, user_label, secret_data, credential_data,"
                + " priority, version) values (gen_random_uuid()::text, 'otp', " + literal(userId) + ", "
                + System.currentTimeMillis() + ", 'phone', "
                + literal(Json.toJson(Map.of("value", "legacy-otp-secret-12"))) + ", "
                + literal(TOTP_DATA) + ", 20, 0)");
        clearUserCache();

        Metrics metrics = new Metrics(OPENBAO_METRICS_URL);
        Assertions.assertEquals("legacy-otp-secret-12", storedValue(realm, "legacy"));
        Assertions.assertEquals(200, login(KEYCLOAK_0_URL, realm, "legacy", totpCode("legacy-otp-secret-12")));
        Assertions.assertEquals(0, metrics.counterIncrement(OTP_TRANSIT_CALLS));
    }

    @Test
    void base32EncodedSecretWorks() throws Exception {
        // With secretEncoding BASE32, the BASE32 text is encrypted and is decoded after decryption.
        String base32 = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
        createUser(realm, keycloak0, "carol", otpCredential(base32, "{\"subType\":\"totp\",\"digits\":6,"
                + "\"period\":30,\"algorithm\":\"HmacSHA1\",\"counter\":0,\"secretEncoding\":\"BASE32\"}"));

        Assertions.assertTrue(storedValue(realm, "carol").startsWith(PREFIX));
        String code = new TimeBasedOTP("HmacSHA1", 6, 30, 1).generateTOTP(Base32.decode(base32));
        Assertions.assertEquals(200, login(KEYCLOAK_0_URL, realm, "carol", code));
    }

    private static KeycloakRestClientExtension admin(int node) {
        return node == 0 ? keycloak0 : keycloak1;
    }

    private static void clearUserCache() {
        for (KeycloakRestClientExtension keycloak : List.of(keycloak0, keycloak1)) {
            HttpResponse<JsonNode> resp = keycloak.sendRequest(realm.path("/clear-user-cache"), "POST");
            Assertions.assertEquals(204, resp.statusCode());
        }
    }
}
