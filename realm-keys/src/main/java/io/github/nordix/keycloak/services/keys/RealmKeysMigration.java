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
 * Each key component is written back with {@link RealmModel#updateComponent}, which calls the
 * protected factory's validateConfiguration (where encryption happens) and sends cluster invalidation.
 * Current stage: the factories do not encrypt yet, so a run rewrites the components unchanged.
 */
public final class RealmKeysMigration {

    private static final Logger logger = Logger.getLogger(RealmKeysMigration.class);

    /**
     * Experiment knob, not a product option: name of a realm whose migration fails after
     * its first component has been updated.
     */
    static final String FAIL_REALM_ENV = "KC_SECRETS_PROVIDER_MIGRATION_FAIL_REALM";

    private RealmKeysMigration() {
    }

    /** Protected key components of the realm with their protection state. */
    public static List<Map<String, Object>> status(RealmModel realm) {
        return protectedComponents(realm).stream().map(c -> {
            Map<String, Object> entry = new LinkedHashMap<>();
            entry.put("id", c.getId());
            entry.put("name", c.getName());
            entry.put("providerId", c.getProviderId());
            entry.put("encrypted", ProtectedKeyFields.isEncrypted(c));
            return entry;
        }).toList();
    }

    /**
     * Rewrites every protected component of the realm that still holds cleartext, in the caller's
     * transaction. Returns the names of the rewritten components.
     */
    public static List<String> encryptRealm(KeycloakSession session, RealmModel realm) {
        List<String> updated = new ArrayList<>();
        for (ComponentModel component : protectedComponents(realm)) {
            if (ProtectedKeyFields.isEncrypted(component)) {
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
     * Runs {@link #encryptRealm} for every realm, each in its own transaction. A failing realm is
     * reported and the run continues with the next one.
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
                .filter(ProtectedKeyFields::isProtectedType)
                .toList();
    }
}
