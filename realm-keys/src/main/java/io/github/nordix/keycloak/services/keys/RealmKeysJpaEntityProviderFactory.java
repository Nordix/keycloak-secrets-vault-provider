package io.github.nordix.keycloak.services.keys;

import java.util.List;

import org.keycloak.Config;
import org.keycloak.connections.jpa.entityprovider.JpaEntityProvider;
import org.keycloak.connections.jpa.entityprovider.JpaEntityProviderFactory;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;

/**
 * Registers the Liquibase changelog that migrates existing realm keys on upgrade. It provides no JPA entities.
 * Keycloak runs the changelog at startup and tracks it in a separate table, named DATABASECHANGELOG_ followed by
 * the first 10 characters of the factory ID.
 */
public class RealmKeysJpaEntityProviderFactory implements JpaEntityProviderFactory {

    public static final String ID = "secrets-provider-realm-keys";

    static final String CHANGELOG = "META-INF/secrets-provider-realm-keys-changelog.xml";

    private static final JpaEntityProvider PROVIDER = new JpaEntityProvider() {
        @Override
        @SuppressWarnings("removal")
        public List<Class<?>> getEntities() {
            return List.of();
        }

        @Override
        public String getChangelogLocation() {
            return CHANGELOG;
        }

        @Override
        public String getFactoryId() {
            return ID;
        }

        @Override
        public void close() {
        }
    };

    @Override
    public JpaEntityProvider create(KeycloakSession session) {
        return PROVIDER;
    }

    @Override
    public void init(Config.Scope config) {
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
    }

    @Override
    public void close() {
    }

    @Override
    public String getId() {
        return ID;
    }
}
