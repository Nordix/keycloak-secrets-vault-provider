package io.github.nordix.keycloak.services.keys;

import java.security.KeyPair;
import java.security.PublicKey;

import org.jboss.logging.Logger;
import org.keycloak.component.ComponentModel;
import org.keycloak.component.ComponentValidationException;
import org.keycloak.crypto.KeyWrapper;
import org.keycloak.keys.GeneratedEddsaKeyProvider;
import org.keycloak.keys.GeneratedEddsaKeyProviderFactory;
import org.keycloak.keys.KeyProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;

import io.github.nordix.keycloak.services.keys.ProtectedEcKeys.Family;

/**
 * Replaces the built-in "eddsa-generated" key provider factory by using the same provider ID.
 * See {@link ProtectedEcKeys}.
 */
public class ProtectedGeneratedEddsaKeyProviderFactory extends GeneratedEddsaKeyProviderFactory {

    private static final Logger LOGGER = Logger.getLogger(ProtectedGeneratedEddsaKeyProviderFactory.class);

    private static final ProtectedField FIELD = ProtectedField.EDDSA_PRIVATE_KEY;

    @Override
    public KeyProvider create(KeycloakSession session, ComponentModel model) {
        return new GeneratedEddsaKeyProvider(session.getContext().getRealm(), model) {
            @Override
            protected KeyWrapper loadKey(RealmModel realm, ComponentModel m) {
                if (!FIELD.isEncrypted(m)) {
                    return super.loadKey(realm, m);
                }
                try {
                    PublicKey publicKey = ProtectedEcKeys.decodePublicKey(m.get(EDDSA_PUBLIC_KEY_KEY), Family.EDDSA);
                    KeyWrapper metadata = createKeyWrapper(new KeyPair(publicKey, null),
                            m.get(EDDSA_ELLIPTIC_CURVE_KEY));
                    return ProtectedEcKeys.lazy(FIELD, m, metadata, Family.EDDSA);
                } catch (Exception e) {
                    // Same handling as GeneratedEddsaKeyProvider.loadKey, because create() must not throw.
                    LOGGER.debug(e.getMessage(), e);
                    LOGGER.warnf("Exception at decodeEddsaPublicKey. %s", e.toString());
                    return null;
                }
            }
        };
    }

    @Override
    public void validateConfiguration(KeycloakSession session, RealmModel realm, ComponentModel model)
            throws ComponentValidationException {
        String publicKeyBefore = model.get(EDDSA_PUBLIC_KEY_KEY);
        super.validateConfiguration(session, realm, model);
        ProtectedEcKeys.afterParentValidation(FIELD, realm, model, EDDSA_PUBLIC_KEY_KEY, publicKeyBefore,
                Family.EDDSA);
    }

    @Override
    public int order() {
        return 1;
    }
}
