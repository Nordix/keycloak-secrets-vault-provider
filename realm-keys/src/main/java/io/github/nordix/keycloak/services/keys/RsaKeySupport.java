package io.github.nordix.keycloak.services.keys;

import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPublicKey;
import java.util.Locale;

import org.keycloak.common.util.PemUtils;
import org.keycloak.component.ComponentModel;
import org.keycloak.component.ComponentValidationException;
import org.keycloak.crypto.KeyUse;
import org.keycloak.crypto.KeyWrapper;
import org.keycloak.keys.Attributes;
import org.keycloak.provider.ConfigurationValidationHelper;

/**
 * Shared logic of the protected "rsa-generated" and "rsa-enc-generated" factories.
 *
 * The private key PEM is stored as Transit ciphertext. The certificate and kid stay cleartext, so the public key is
 * available without calling Transit.
 */
final class RsaKeySupport {

    static final ProtectedKeyField FIELD = ProtectedKeyField.PRIVATE_KEY;

    /** Gives access to {@code AbstractRsaKeyProvider.createKeyWrapper}, which is protected. */
    @FunctionalInterface
    interface KeyWrapperFactory {
        KeyWrapper create(KeyPair keyPair, X509Certificate certificate, KeyUse keyUse);
    }

    private RsaKeySupport() {
    }

    /**
     * The public key comes from the certificate and, unlike in the built-in provider, is not derived from the private
     * key, which is decrypted only when it is used. A mismatched pair is not detected, so tokens fail validation.
     */
    static KeyWrapper loadEncryptedKey(ComponentModel model, KeyWrapperFactory factory) {
        X509Certificate certificate = PemUtils.decodeCertificate(model.get(Attributes.CERTIFICATE_KEY));
        PublicKey publicKey = certificate.getPublicKey();
        KeyUse keyUse = KeyUse.valueOf(model.get(Attributes.KEY_USE, KeyUse.SIG.name()).toUpperCase(Locale.ROOT));
        KeyWrapper metadata = factory.create(new KeyPair(publicKey, null), certificate, keyUse);
        return new LazyPrivateKeyWrapper(metadata, FIELD.decryptor(model, KeyDecoder.RSA_PEM));
    }

    /**
     * Validates an encrypted component, reading the key size from the certificate. Returns false if the key size
     * changed or the certificate is missing. The key is then removed so that the parent factory generates a new one,
     * as the built-in factory does.
     */
    static boolean validateEncrypted(ComponentModel model, int defaultKeySize) {
        // Same checks as AbstractRsaKeyProviderFactory and AbstractGeneratedRsaKeyProviderFactory.
        ConfigurationValidationHelper.check(model)
                .checkLong(Attributes.PRIORITY_PROPERTY, false)
                .checkBoolean(Attributes.ENABLED_PROPERTY, false)
                .checkBoolean(Attributes.ACTIVE_PROPERTY, false)
                .checkList(Attributes.KEY_SIZE_PROPERTY.get(), false);
        String certificatePem = model.get(Attributes.CERTIFICATE_KEY);
        if (certificatePem == null) {
            FIELD.remove(model);
            return false;
        }
        X509Certificate certificate;
        try {
            certificate = PemUtils.decodeCertificate(certificatePem);
        } catch (RuntimeException e) {
            throw new ComponentValidationException("Failed to decode certificate", e);
        }
        if (certificate == null || !(certificate.getPublicKey() instanceof RSAPublicKey publicKey)) {
            throw new ComponentValidationException("Certificate does not have an RSA public key");
        }
        int size = model.get(Attributes.KEY_SIZE_KEY, defaultKeySize);
        if (publicKey.getModulus().bitLength() != size) {
            FIELD.remove(model);
            model.getConfig().remove(Attributes.CERTIFICATE_KEY);
            return false;
        }
        FIELD.decryptForValidation(model, KeyDecoder.RSA_PEM);
        return true;
    }
}
