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
import org.keycloak.keys.GeneratedEcdsaKeyProvider;
import org.keycloak.keys.GeneratedEcdsaKeyProviderFactory;
import org.keycloak.keys.KeyProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;

import io.github.nordix.keycloak.services.keys.ProtectedEcKeys.Family;

/**
 * Replaces the built-in "ecdsa-generated" key provider factory by using the same provider ID.
 * See {@link ProtectedEcKeys}.
 */
public class ProtectedGeneratedEcdsaKeyProviderFactory extends GeneratedEcdsaKeyProviderFactory {

    private static final Logger LOGGER = Logger.getLogger(ProtectedGeneratedEcdsaKeyProviderFactory.class);

    private static final ProtectedField FIELD = ProtectedField.ECDSA_PRIVATE_KEY;

    @Override
    public KeyProvider create(KeycloakSession session, ComponentModel model) {
        return new GeneratedEcdsaKeyProvider(session.getContext().getRealm(), model) {
            @Override
            protected KeyWrapper loadKey(RealmModel realm, ComponentModel m) {
                if (!FIELD.isEncrypted(m)) {
                    return super.loadKey(realm, m);
                }
                try {
                    PublicKey publicKey = ProtectedEcKeys.decodePublicKey(m.get(ECDSA_PUBLIC_KEY_KEY), Family.EC);
                    String certificatePem = m.get(Attributes.CERTIFICATE_KEY);
                    X509Certificate certificate = certificatePem != null
                            ? PemUtils.decodeCertificate(certificatePem) : null;
                    String algorithm = convertECDomainParmNistRepToJWSAlgorithm(m.get(ECDSA_ELLIPTIC_CURVE_KEY));
                    KeyWrapper metadata = createKeyWrapper(new KeyPair(publicKey, null), algorithm, KeyUse.SIG,
                            certificate);
                    return ProtectedEcKeys.lazy(FIELD, m, metadata, Family.EC);
                } catch (Exception e) {
                    // Same handling as GeneratedEcdsaKeyProvider.loadKey, because create() must not throw.
                    LOGGER.debug(e.getMessage(), e);
                    LOGGER.warnf("Exception at decodeEcdsaPublicKey. %s", e.toString());
                    return null;
                }
            }
        };
    }

    @Override
    public void validateConfiguration(KeycloakSession session, RealmModel realm, ComponentModel model)
            throws ComponentValidationException {
        String publicKeyBefore = model.get(ECDSA_PUBLIC_KEY_KEY);
        super.validateConfiguration(session, realm, model);
        ProtectedEcKeys.afterParentValidation(FIELD, realm, model, ECDSA_PUBLIC_KEY_KEY, publicKeyBefore, Family.EC);
    }

    @Override
    public int order() {
        return 1;
    }
}
