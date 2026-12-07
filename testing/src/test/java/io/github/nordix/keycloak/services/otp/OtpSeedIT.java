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
import static io.github.nordix.keycloak.services.otp.OtpSupport.PREFIX;
import static io.github.nordix.keycloak.services.otp.OtpSupport.TOTP_DATA;
import static io.github.nordix.keycloak.services.otp.OtpSupport.createUser;
import static io.github.nordix.keycloak.services.otp.OtpSupport.login;
import static io.github.nordix.keycloak.services.otp.OtpSupport.otpCredential;
import static io.github.nordix.keycloak.services.otp.OtpSupport.storedValue;
import static io.github.nordix.keycloak.services.otp.OtpSupport.totpCode;
import static io.github.nordix.keycloak.services.otp.OtpSupport.wrappedSeed;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import io.github.nordix.junit.KeycloakRestClientExtension;
import io.github.nordix.junit.LoggingExtension;
import io.github.nordix.junit.ManagedRealm;
import io.github.nordix.junit.Metrics;

/**
 * A Transit-wrapped seed is shared by up to seed-max-uses credentials, which is 2 in the test environment. Each node
 * unwraps a seed once.
 *
 * All realms share one Transit key, so a node's current seed may be partly used by earlier tests. Each test first
 * fills the current seed of the node it writes through, so that its next credential starts a new seed.
 */
@ExtendWith(LoggingExtension.class)
class OtpSeedIT {

    @RegisterExtension
    private static final KeycloakRestClientExtension keycloak0 = new KeycloakRestClientExtension(KEYCLOAK_0_URL);

    @RegisterExtension
    private static final KeycloakRestClientExtension keycloak1 = new KeycloakRestClientExtension(KEYCLOAK_1_URL);

    @RegisterExtension
    private static final ManagedRealm realm = new ManagedRealm(keycloak0, () -> OtpSupport.realmConfig("otp-seed-it"));

    @Test
    void newSeedIsWrappedOnceAndNotDecryptedOnCreatingNode() throws Exception {
        fillCurrentSeed(keycloak0);
        Metrics metrics = new Metrics(OPENBAO_METRICS_URL);
        createUser(realm, keycloak0, "alice", otpCredential("alice-otp-secret-1234", TOTP_DATA));
        Assertions.assertEquals(200, login(KEYCLOAK_0_URL, realm, "alice", totpCode("alice-otp-secret-1234")));
        Assertions.assertEquals(1, metrics.counterIncrement(OTP_TRANSIT_CALLS),
                "new seed wrapped once, no decrypt on the node that created the seed");
    }

    @Test
    void seedSharedUntilMaxUsesThenReplaced() throws Exception {
        fillCurrentSeed(keycloak0);
        Metrics metrics = new Metrics(OPENBAO_METRICS_URL);
        createUser(realm, keycloak0, "user1", otpCredential("secret-of-u1-123456", TOTP_DATA));
        createUser(realm, keycloak0, "user2", otpCredential("secret-of-u2-123456", TOTP_DATA));
        createUser(realm, keycloak0, "user3", otpCredential("secret-of-u3-123456", TOTP_DATA));

        Assertions.assertEquals(wrappedSeed(realm, "user1"), wrappedSeed(realm, "user2"));
        Assertions.assertNotEquals(wrappedSeed(realm, "user1"), wrappedSeed(realm, "user3"));
        Assertions.assertEquals(2, metrics.counterIncrement(OTP_TRANSIT_CALLS), "two seeds wrapped");
    }

    @ParameterizedTest(name = "seed created on keycloak-{0}, used on keycloak-{1}")
    @CsvSource({ "0, 1", "1, 0" })
    void seedIsDecryptedOncePerNode(int writer, int reader) throws Exception {
        KeycloakRestClientExtension admin = writer == 0 ? keycloak0 : keycloak1;
        fillCurrentSeed(admin);
        createUser(realm, admin, "user1", otpCredential("secret-of-u1-123456", TOTP_DATA));
        createUser(realm, admin, "user2", otpCredential("secret-of-u2-123456", TOTP_DATA));
        Assertions.assertEquals(wrappedSeed(realm, "user1"), wrappedSeed(realm, "user2"));
        Metrics metrics = new Metrics(OPENBAO_METRICS_URL);

        // The node that created the seed still has it in memory.
        Assertions.assertEquals(200, login(keycloakUrl(writer), realm, "user1", totpCode("secret-of-u1-123456")));
        Assertions.assertEquals(0, metrics.counterIncrement(OTP_TRANSIT_CALLS));

        // The other node has not seen the seed and decrypts it once.
        Assertions.assertEquals(200, login(keycloakUrl(reader), realm, "user2", totpCode("secret-of-u2-123456")));
        Assertions.assertEquals(1, metrics.counterIncrement(OTP_TRANSIT_CALLS));
    }

    @Test
    void storedTransitKeyNameIsNotUsedForDecryption() throws Exception {
        // A user admin can create a credential whose value names any Transit key.
        fillCurrentSeed(keycloak0);
        createUser(realm, keycloak0, "dave", otpCredential("dave-otp-secret-12345", TOTP_DATA));
        String[] parts = storedValue(realm, "dave").substring(PREFIX.length()).split("\\|");
        parts[0] = "../../sys/health";
        String crafted = PREFIX + String.join("|", parts);

        createUser(realm, keycloak0, "dave2", otpCredential(crafted, TOTP_DATA));
        Assertions.assertEquals(crafted, storedValue(realm, "dave2"));

        // keycloak-1 has not seen the new seed, so it decrypts it with the configured key.
        Metrics metrics = new Metrics(OPENBAO_METRICS_URL);
        Assertions.assertEquals(200, login(KEYCLOAK_1_URL, realm, "dave2", totpCode("dave-otp-secret-12345")));
        Assertions.assertEquals(1, metrics.counterIncrement(OTP_TRANSIT_CALLS));
    }

    /**
     * Creates credentials through the node until two consecutive ones share a seed. With seed-max-uses 2 that seed
     * then has no uses left, so the next credential created through the node gets a new seed.
     */
    private static void fillCurrentSeed(KeycloakRestClientExtension node) {
        String previous = null;
        for (int i = 0; i < 3; i++) {
            String username = "filler" + i;
            createUser(realm, node, username, otpCredential("filler-otp-secret-" + i, TOTP_DATA));
            String seed = wrappedSeed(realm, username);
            if (seed.equals(previous)) {
                return;
            }
            previous = seed;
        }
        throw new IllegalStateException("Seed not shared by consecutive credentials; is seed-max-uses 2?");
    }
}
