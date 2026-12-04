package io.github.nordix.keycloak.services.keys;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.jboss.logging.Logger;
import org.keycloak.component.ComponentModel;
import org.keycloak.keys.KeyProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.RealmModel;
import org.keycloak.models.utils.KeycloakModelUtils;

/**
 * Encrypts the cleartext keys of protected key providers through the model API.
 *
 * Each key component is written back with {@link RealmModel#updateComponent}. It calls the validateConfiguration
 * of the protected factory, where the encryption happens, and sends a cluster invalidation.
 */
public final class RealmKeysMigration {

    private static Logger logger = Logger.getLogger(RealmKeysMigration.class);

    /**
     * For testing failure handling only, not a supported option. Names a realm whose migration fails after its
     * first component has been updated.
     */
    static final String FAIL_REALM_ENV = "KC_SECRETS_PROVIDER_MIGRATION_FAIL_REALM";

    private RealmKeysMigration() {
    }

    public static List<Map<String, Object>> status(RealmModel realm) {
        return protectedComponents(realm).stream().map(c -> {
            Map<String, Object> entry = new LinkedHashMap<>();
            entry.put("id", c.getId());
            entry.put("name", c.getName());
            entry.put("providerId", c.getProviderId());
            entry.put("encrypted", ProtectedKeyField.of(c).isEncrypted(c));
            return entry;
        }).toList();
    }

    /** Runs in the caller's transaction. Returns the names of the updated components. */
    public static List<String> encryptRealm(KeycloakSession session, RealmModel realm) {
        List<String> updated = new ArrayList<>();
        for (ComponentModel component : protectedComponents(realm)) {
            if (ProtectedKeyField.of(component).isEncrypted(component)) {
                continue;
            }
            realm.updateComponent(component);
            updated.add(component.getName());
            if (realm.getName().equals(System.getenv(FAIL_REALM_ENV))) {
                throw new IllegalStateException("Simulated failure in realm " + realm.getName());
            }
        }
        return updated;
    }

    /**
     * Each realm is encrypted in its own transaction. A failing realm is reported in the result and the run
     * continues with the next one.
     */
    public static Map<String, Object> encryptAllRealms(KeycloakSession session) {
        KeycloakSessionFactory factory = session.getKeycloakSessionFactory();
        List<String> realmIds = session.realms().getRealmsStream().map(RealmModel::getId).toList();

        long start = System.nanoTime();
        List<Map<String, Object>> results = new ArrayList<>();
        int components = 0;
        int failures = 0;
        for (String realmId : realmIds) {
            Map<String, Object> result = new LinkedHashMap<>();
            result.put("realmId", realmId);
            long realmStart = System.nanoTime();
            try {
                List<String> updated = KeycloakModelUtils.runJobInTransactionWithResult(factory, s -> {
                    RealmModel realm = s.realms().getRealm(realmId);
                    s.getContext().setRealm(realm);
                    result.put("realm", realm.getName());
                    return encryptRealm(s, realm);
                });
                result.put("updated", updated);
                components += updated.size();
            } catch (RuntimeException e) {
                failures++;
                result.put("error", e.getMessage());
                logger.warnf(e, "Realm key migration failed for realm %s", realmId);
            }
            result.put("millis", (System.nanoTime() - realmStart) / 1_000_000);
            results.add(result);
        }

        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("realms", realmIds.size());
        summary.put("components", components);
        summary.put("failures", failures);
        summary.put("millis", (System.nanoTime() - start) / 1_000_000);
        summary.put("results", results);
        return summary;
    }

    private static List<ComponentModel> protectedComponents(RealmModel realm) {
        return realm.getComponentsStream(realm.getId(), KeyProvider.class.getName())
                .filter(c -> ProtectedKeyField.of(c) != null)
                .toList();
    }
}
