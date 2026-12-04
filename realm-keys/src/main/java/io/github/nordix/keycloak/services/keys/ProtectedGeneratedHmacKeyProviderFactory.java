package io.github.nordix.keycloak.services.keys;

import java.util.stream.Stream;

import org.keycloak.component.ComponentModel;
import org.keycloak.component.ComponentValidationException;
import org.keycloak.crypto.Algorithm;
import org.keycloak.crypto.KeyType;
import org.keycloak.crypto.KeyUse;
import org.keycloak.crypto.KeyWrapper;
import org.keycloak.keys.Attributes;
import org.keycloak.keys.GeneratedHmacKeyProvider;
import org.keycloak.keys.GeneratedHmacKeyProviderFactory;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;

/**
 * Replaces the built-in "hmac-generated" key provider factory by using the same provider ID.
 * See {@link ProtectedSecretKeys}.
 */
public class ProtectedGeneratedHmacKeyProviderFactory extends GeneratedHmacKeyProviderFactory {

    @Override
    public GeneratedHmacKeyProvider create(KeycloakSession session, ComponentModel model) {
        if (!ProtectedSecretKeys.FIELD.isEncrypted(model)) {
            return super.create(session, model);
        }
        return new ProtectedHmacKeyProvider(model);
    }

    @Override
    public void validateConfiguration(KeycloakSession session, RealmModel realm, ComponentModel model)
            throws ComponentValidationException {
        if (ProtectedSecretKeys.FIELD.isEncrypted(model)
                && ProtectedSecretKeys.validateEncrypted(model, getDefaultKeySize())) {
            return;
        }
        super.validateConfiguration(session, realm, model);
        ProtectedSecretKeys.encrypt(model);
    }

    @Override
    public int order() {
        return 1;
    }

    /** Subclass because the factory's create() return type is GeneratedHmacKeyProvider. */
    private static class ProtectedHmacKeyProvider extends GeneratedHmacKeyProvider {

        private final ComponentModel model;

        ProtectedHmacKeyProvider(ComponentModel model) {
            super(ProtectedSecretKeys.withoutSecretDecoding(model));
            this.model = model;
        }

        @Override
        public Stream<KeyWrapper> getKeysStream() {
            // Same algorithm default as GeneratedHmacKeyProvider.
            return Stream.of(ProtectedSecretKeys.keyWrapper(model, KeyUse.SIG, KeyType.OCT,
                    model.get(Attributes.ALGORITHM_KEY, Algorithm.HS256)));
        }
    }
}
