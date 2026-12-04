package io.github.nordix.keycloak.services.keys;

import java.security.KeyPair;
import java.security.PublicKey;
import java.security.cert.X509Certificate;

import org.jboss.logging.Logger;
import org.keycloak.common.util.PemUtils;
import org.keycloak.component.ComponentModel;
import org.keycloak.component.ComponentValidationException;
import org.keycloak.crypto.KeyUse;
import org.keycloak.crypto.KeyWrapper;
import org.keycloak.keys.Attributes;
import org.keycloak.keys.GeneratedEcdhKeyProvider;
import org.keycloak.keys.GeneratedEcdhKeyProviderFactory;
import org.keycloak.keys.KeyProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;

import io.github.nordix.keycloak.services.keys.ProtectedEcKeys.Family;

/**
 * Replaces the built-in "ecdh-generated" key provider factory by using the same provider ID.
 * See {@link ProtectedEcKeys}.
 *
 * As in the built-in factory, the ECDH-ES fallback component has no "ecdhAlgorithm", so its key never matches the
 * lookup and every lookup creates another "fallback-ECDH-ES" component. With this factory, each of them also costs
 * a Transit encrypt call.
 */
public class ProtectedGeneratedEcdhKeyProviderFactory extends GeneratedEcdhKeyProviderFactory {

    private static final Logger LOGGER = Logger.getLogger(ProtectedGeneratedEcdhKeyProviderFactory.class);

    private static final ProtectedField FIELD = ProtectedField.ECDH_PRIVATE_KEY;

    @Override
    public KeyProvider create(KeycloakSession session, ComponentModel model) {
        return new GeneratedEcdhKeyProvider(session.getContext().getRealm(), model) {
            @Override
            protected KeyWrapper loadKey(RealmModel realm, ComponentModel m) {
                if (!FIELD.isEncrypted(m)) {
                    return super.loadKey(realm, m);
                }
                try {
                    PublicKey publicKey = ProtectedEcKeys.decodePublicKey(m.get(ECDH_PUBLIC_KEY_KEY), Family.EC);
                    String certificatePem = m.get(Attributes.CERTIFICATE_KEY);
                    X509Certificate certificate = certificatePem != null
                            ? PemUtils.decodeCertificate(certificatePem) : null;
                    KeyWrapper metadata = createKeyWrapper(new KeyPair(publicKey, null), m.get(ECDH_ALGORITHM_KEY),
                            KeyUse.ENC, certificate);
                    return ProtectedEcKeys.lazy(FIELD, m, metadata, Family.EC);
                } catch (Exception e) {
                    // Same handling as GeneratedEcdhKeyProvider.loadKey, because create() must not throw.
                    LOGGER.debug(e.getMessage(), e);
                    LOGGER.warnf("Exception at decodeEcdhPublicKey. %s", e.toString());
                    return null;
                }
            }
        };
    }

    @Override
    public void validateConfiguration(KeycloakSession session, RealmModel realm, ComponentModel model)
            throws ComponentValidationException {
        String publicKeyBefore = model.get(ECDH_PUBLIC_KEY_KEY);
        super.validateConfiguration(session, realm, model);
        ProtectedEcKeys.afterParentValidation(FIELD, realm, model, ECDH_PUBLIC_KEY_KEY, publicKeyBefore, Family.EC);
    }

    @Override
    public int order() {
        return 1;
    }
}
