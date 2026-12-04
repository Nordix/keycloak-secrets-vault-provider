package io.github.nordix.keycloak.services.keys;

import org.keycloak.Config;
import org.keycloak.component.ComponentModel;
import org.keycloak.component.ComponentValidationException;
import org.keycloak.crypto.KeyUse;
import org.keycloak.crypto.KeyWrapper;
import org.keycloak.keys.Attributes;
import org.keycloak.keys.GeneratedRsaEncKeyProviderFactory;
import org.keycloak.keys.ImportedRsaKeyProvider;
import org.keycloak.keys.KeyProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;

/**
 * Replaces the built-in "rsa-enc-generated" key provider factory by using the same provider ID.
 * See {@link ProtectedRsaKeys}.
 *
 * As in the built-in factory, the provider is an {@link ImportedRsaKeyProvider}, which marks the key passive once
 * the certificate expires.
 */
public class ProtectedGeneratedRsaEncKeyProviderFactory extends GeneratedRsaEncKeyProviderFactory {

    /** Copy of the parent class default, which is private there. */
    private int defaultKeySize = 2048;

    @Override
    public void init(Config.Scope config) {
        super.init(config);
        defaultKeySize = config.getInt(Attributes.KEY_SIZE_KEY, 2048);
    }

    @Override
    public KeyProvider create(KeycloakSession session, ComponentModel model) {
        model.put(Attributes.KEY_USE, KeyUse.ENC.name());
        return new ImportedRsaKeyProvider(session.getContext().getRealm(), model) {
            @Override
            public KeyWrapper loadKey(RealmModel realm, ComponentModel m) {
                if (!ProtectedRsaKeys.FIELD.isEncrypted(m)) {
                    return super.loadKey(realm, m);
                }
                return ProtectedRsaKeys.loadEncryptedKey(m, this::createKeyWrapper);
            }
        };
    }

    @Override
    public void validateConfiguration(KeycloakSession session, RealmModel realm, ComponentModel model)
            throws ComponentValidationException {
        if (ProtectedRsaKeys.FIELD.isEncrypted(model) && ProtectedRsaKeys.validateEncrypted(model, defaultKeySize)) {
            return;
        }
        super.validateConfiguration(session, realm, model);
        ProtectedRsaKeys.FIELD.encrypt(model);
    }

    @Override
    public int order() {
        return 1;
    }
}
