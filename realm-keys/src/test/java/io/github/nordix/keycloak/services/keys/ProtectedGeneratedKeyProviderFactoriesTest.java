package io.github.nordix.keycloak.services.keys;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.admin.client.Keycloak;
import org.keycloak.crypto.Algorithm;
import org.keycloak.crypto.KeyUse;
import org.keycloak.keys.KeyProvider;
import org.keycloak.models.RealmModel;
import org.keycloak.representations.idm.ComponentRepresentation;
import org.keycloak.representations.idm.RealmRepresentation;
import org.keycloak.testframework.annotations.InjectAdminClient;
import org.keycloak.testframework.annotations.KeycloakIntegrationTest;
import org.keycloak.testframework.remote.runonserver.InjectRunOnServer;
import org.keycloak.testframework.remote.runonserver.RunOnServerClient;

/**
 * Verifies that the protected key provider factories replace the built-in generated ones,
 * and that realm creation and fallback key creation produce components of the protected types.
 */
@KeycloakIntegrationTest(config = TransitServerConfig.class)
public class ProtectedGeneratedKeyProviderFactoriesTest {

    private static final String REALM = "generated-keys-lifecycle";

    /** Built-in provider ID -> our replacement. */
    private static final Map<String, Class<?>> OVERRIDES = Map.of(
            "rsa-generated", ProtectedGeneratedRsaKeyProviderFactory.class,
            "rsa-enc-generated", ProtectedGeneratedRsaEncKeyProviderFactory.class,
            "hmac-generated", ProtectedGeneratedHmacKeyProviderFactory.class,
            "aes-generated", ProtectedGeneratedAesKeyProviderFactory.class,
            "ecdsa-generated", ProtectedGeneratedEcdsaKeyProviderFactory.class,
            "eddsa-generated", ProtectedGeneratedEddsaKeyProviderFactory.class,
            "ecdh-generated", ProtectedGeneratedEcdhKeyProviderFactory.class);

    /** Provider IDs that Keycloak creates for every new realm (DefaultKeyProviders). */
    private static final List<String> DEFAULT_REALM_PROVIDERS = List.of(
            "rsa-generated", "rsa-enc-generated", "hmac-generated", "aes-generated");

    @InjectRunOnServer(permittedPackages = "io.github.nordix.keycloak.services.keys")
    RunOnServerClient runOnServer;

    @InjectAdminClient
    Keycloak adminClient;

    @BeforeEach
    public void createRealm() {
        RealmRepresentation rep = new RealmRepresentation();
        rep.setRealm(REALM);
        rep.setEnabled(true);
        adminClient.realms().create(rep);
    }

    @AfterEach
    public void removeRealm() {
        adminClient.realm(REALM).remove();
    }

    @Test
    public void overridesReplaceBuiltInFactories() {
        OVERRIDES.forEach((providerId, expected) -> {
            String actual = runOnServer.fetchString(session -> session.getKeycloakSessionFactory()
                    .getProviderFactory(KeyProvider.class, providerId).getClass().getName());
            Assertions.assertEquals(expected.getName(), actual, providerId);
        });
    }

    @Test
    public void realmCreateAddsDefaultProviders() {
        List<String> providerIds = keyComponents().stream().map(ComponentRepresentation::getProviderId).toList();
        Assertions.assertTrue(providerIds.containsAll(DEFAULT_REALM_PROVIDERS), providerIds.toString());
    }

    @Test
    public void fallbackKeysForAlgorithmsWithoutDefaultProvider() {
        // Requesting an active key for an algorithm with no configured provider triggers createFallbackKeys.
        runOnServer.run(session -> {
            RealmModel realm = session.realms().getRealmByName(REALM);
            session.getContext().setRealm(realm);
            session.keys().getActiveKey(realm, KeyUse.SIG, Algorithm.ES256);
            session.keys().getActiveKey(realm, KeyUse.SIG, Algorithm.EdDSA);
        });

        // ECDH: the fallback component is created, but the lookup still fails because the fallback
        // config has no ecdhAlgorithm (stock Keycloak 26.8.2 behavior, our factory passes through).
        for (int i = 0; i < 2; i++) {
            runOnServer.run(session -> {
                RealmModel realm = session.realms().getRealmByName(REALM);
                session.getContext().setRealm(realm);
                try {
                    session.keys().getActiveKey(realm, KeyUse.ENC, Algorithm.ECDH_ES);
                } catch (RuntimeException expected) {
                    // stock behavior, see above
                }
            });
        }

        List<ComponentRepresentation> components = keyComponents();
        for (String providerId : List.of("ecdsa-generated", "eddsa-generated", "ecdh-generated")) {
            Assertions.assertTrue(components.stream().anyMatch(
                    c -> c.getProviderId().equals(providerId) && c.getName().startsWith("fallback-")),
                    providerId + " fallback not created");
        }

        long ecdhFallbacks = components.stream().filter(c -> c.getProviderId().equals("ecdh-generated")).count();
        System.out.println("=== ecdh-generated fallback components created by 2 lookups: " + ecdhFallbacks);
    }

    private List<ComponentRepresentation> keyComponents() {
        String realmId = adminClient.realm(REALM).toRepresentation().getId();
        return adminClient.realm(REALM).components().query(realmId, KeyProvider.class.getName());
    }
}
