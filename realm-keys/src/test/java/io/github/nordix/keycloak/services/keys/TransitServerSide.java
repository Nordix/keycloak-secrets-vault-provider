package io.github.nordix.keycloak.services.keys;

import java.util.LinkedHashMap;
import java.util.Map;

import org.keycloak.component.ComponentModel;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.crypto.KeyUse;
import org.keycloak.keys.Attributes;
import org.keycloak.keys.KeyProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.testframework.remote.providers.runonserver.FetchOnServer;
import org.keycloak.testframework.remote.providers.runonserver.RunOnServer;

import io.github.nordix.baoclient.BaoClient;

/**
 * Code run inside Keycloak via RunOnServer. Kept apart from test classes: the server deserializes lambdas by
 * loading their declaring class, and the server classpath has no admin client classes.
 */
public final class TransitServerSide {

    private TransitServerSide() {
    }

    static ComponentModel component(KeycloakSession session, String realmName, String providerId) {
        RealmModel realm = session.realms().getRealmByName(realmName);
        return realm.getComponentsStream(realm.getId(), KeyProvider.class.getName())
                .filter(c -> c.getProviderId().equals(providerId))
                .findFirst().orElseThrow();
    }

    public static FetchOnServer componentId(String realmName, String providerId) {
        return session -> component(session, realmName, providerId).getId();
    }

    /** Stored component config (first values), as Keycloak's model API returns it. */
    public static FetchOnServer componentConfig(String realmName, String providerId) {
        return session -> {
            Map<String, String> config = new LinkedHashMap<>();
            component(session, realmName, providerId).getConfig().forEach((k, v) -> config.put(k, v.get(0)));
            return config;
        };
    }

    /** Replaces the stored ciphertext with the decrypted PEM directly in the DB, bypassing validateConfiguration. */
    public static RunOnServer writeCleartextKey(String realmName, String componentId) {
        return session -> {
            RealmModel realm = session.realms().getRealmByName(realmName);
            session.getContext().setRealm(realm);
            ComponentModel model = realm.getComponent(componentId);
            String kid = session.keys().getActiveKey(realm, KeyUse.SIG, "RS256").getKid();
            String pem = TransitKeyProtection.get().decryptUncached(
                    model.get(TransitKeyProtection.TRANSIT_KEY_FIELD), realm.getId(), kid,
                    model.get(Attributes.PRIVATE_KEY_KEY));
            var em = session.getProvider(JpaConnectionProvider.class).getEntityManager();
            em.createQuery("update ComponentConfigEntity c set c.value = :v where c.component.id = :id and c.name = :n")
                    .setParameter("v", pem).setParameter("id", componentId)
                    .setParameter("n", Attributes.PRIVATE_KEY_KEY)
                    .executeUpdate();
            em.createQuery("delete from ComponentConfigEntity c where c.component.id = :id and c.name = :n")
                    .setParameter("id", componentId).setParameter("n", TransitKeyProtection.TRANSIT_KEY_FIELD)
                    .executeUpdate();
        };
    }

    public static FetchOnServer encryptRealm(String realmName) {
        return session -> {
            RealmModel realm = session.realms().getRealmByName(realmName);
            session.getContext().setRealm(realm);
            return String.join(",", RealmKeysMigration.encryptRealm(session, realm));
        };
    }

    /** "ok" or the Transit error message. */
    public static FetchOnServer tryDecrypt(String transitKey, String realmId, String kid, String ciphertext) {
        return session -> {
            try {
                TransitKeyProtection.get().decryptUncached(transitKey, realmId, kid, ciphertext);
                return "ok";
            } catch (BaoClient.BaoClientException e) {
                return e.getMessage();
            }
        };
    }

    public static RunOnServer resetStats() {
        return session -> {
            TransitKeyProtection.get().encryptStats.reset();
            TransitKeyProtection.get().decryptStats.reset();
        };
    }

    public static RunOnServer clearDecryptCache() {
        return session -> TransitKeyProtection.get().clearCache();
    }

    public static FetchOnServer stats() {
        return session -> "encrypt " + TransitKeyProtection.get().encryptStats
                + ", decrypt " + TransitKeyProtection.get().decryptStats;
    }

    public static FetchOnServer encrypts() {
        return session -> String.valueOf(TransitKeyProtection.get().encryptStats.count());
    }

    public static FetchOnServer decrypts() {
        return session -> String.valueOf(TransitKeyProtection.get().decryptStats.count());
    }
}
