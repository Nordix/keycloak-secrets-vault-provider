package io.github.nordix.keycloak.services.keys;

import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPublicKey;
import java.util.Locale;

import org.keycloak.common.util.KeyUtils;
import org.keycloak.common.util.PemUtils;
import org.keycloak.component.ComponentModel;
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

    /** The public key comes from the certificate. The private key is decrypted when it is used. */
    static KeyWrapper loadEncryptedKey(ComponentModel model, KeyWrapperFactory factory) {
        X509Certificate certificate = PemUtils.decodeCertificate(model.get(Attributes.CERTIFICATE_KEY));
        PublicKey publicKey = certificate.getPublicKey();
        KeyUse keyUse = KeyUse.valueOf(model.get(Attributes.KEY_USE, KeyUse.SIG.name()).toUpperCase(Locale.ROOT));
        KeyWrapper metadata = factory.create(new KeyPair(publicKey, null), certificate, keyUse);
        return new LazyPrivateKeyWrapper(metadata, FIELD.decryptor(model, pem -> decodeMatching(pem, publicKey)));
    }

    /**
     * Validates an encrypted component without calling Transit, reading the key size from the certificate.
     * Returns false if the key size changed. The key is then removed so that the parent factory generates a new one.
     */
    static boolean validateEncrypted(ComponentModel model, int defaultKeySize) {
        X509Certificate certificate = PemUtils.decodeCertificate(model.get(Attributes.CERTIFICATE_KEY));
        int currentSize = ((RSAPublicKey) certificate.getPublicKey()).getModulus().bitLength();
        int size = model.get(Attributes.KEY_SIZE_KEY, defaultKeySize);
        if (currentSize != size) {
            FIELD.remove(model);
            model.getConfig().remove(Attributes.CERTIFICATE_KEY);
            return false;
        }
        // Same checks as AbstractRsaKeyProviderFactory and AbstractGeneratedRsaKeyProviderFactory.
        ConfigurationValidationHelper.check(model)
                .checkLong(Attributes.PRIORITY_PROPERTY, false)
                .checkBoolean(Attributes.ENABLED_PROPERTY, false)
                .checkBoolean(Attributes.ACTIVE_PROPERTY, false)
                .checkList(Attributes.KEY_SIZE_PROPERTY.get(), false);
        return true;
    }

    private static PrivateKey decodeMatching(String pem, PublicKey expected) {
        PrivateKey privateKey = PemUtils.decodePrivateKey(pem);
        if (!KeyUtils.extractPublicKey(privateKey).equals(expected)) {
            throw new IllegalStateException("Decrypted private key does not match the certificate");
        }
        return privateKey;
    }
}
