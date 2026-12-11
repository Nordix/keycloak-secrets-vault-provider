package io.github.nordix.keycloak.services.keys;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.Objects;

import org.keycloak.common.util.CertificateUtils;
import org.keycloak.component.ComponentModel;
import org.keycloak.component.ComponentValidationException;
import org.keycloak.crypto.KeyWrapper;
import org.keycloak.keys.Attributes;
import org.keycloak.models.RealmModel;

/**
 * The private key is stored as Transit ciphertext and the public key as cleartext, so the parent
 * validateConfiguration, which reads only the public key, works unchanged.
 */
final class EcKeySupport {

    enum Family {
        EC("EC"),
        EDDSA("EdDSA");

        final String keyAlgorithm;

        Family(String keyAlgorithm) {
            this.keyAlgorithm = keyAlgorithm;
        }

        KeyDecoder<PrivateKey> decoder() {
            return this == EC ? KeyDecoder.EC : KeyDecoder.EDDSA;
        }
    }

    private EcKeySupport() {
    }

    static PublicKey decodePublicKey(String base64, Family family) throws GeneralSecurityException {
        return KeyFactory.getInstance(family.keyAlgorithm)
                .generatePublic(new X509EncodedKeySpec(Base64.getMimeDecoder().decode(base64)));
    }

    /** {@code metadata} must not contain the private key, which is decrypted when the key is used. */
    static KeyWrapper lazy(ProtectedKeyField field, ComponentModel model, KeyWrapper metadata, Family family) {
        return new LazyPrivateKeyWrapper(metadata, field.decryptor(model, family.decoder()));
    }

    /**
     * Called after the parent factory's validateConfiguration, which may have generated a new cleartext key pair.
     *
     * @param publicKeyBefore public key field value before the parent validation, to detect a new key pair
     */
    static void afterParentValidation(ProtectedKeyField field, RealmModel realm, ComponentModel model,
            String publicKeyField, String publicKeyBefore, Family family) {
        PublicKey publicKey;
        try {
            publicKey = decodePublicKey(model.get(publicKeyField), family);
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw new ComponentValidationException("Failed to decode public key: " + e.getMessage(), e);
        }
        if (!Objects.equals(publicKeyBefore, model.get(publicKeyField))) {
            // The parent generated a new key pair, so the stored certificate belongs to the old one.
            model.getConfig().remove(Attributes.CERTIFICATE_KEY);
        }
        if (family == Family.EC) {
            generateCertificateIfRequested(field, realm, model, publicKey, family);
        }
        if (!field.isEncrypted(model)) {
            field.encrypt(model);
        } else {
            field.decryptForValidation(model, family.decoder());
        }
    }

    /**
     * The built-in EC providers generate the certificate in create(), which needs the private key, but create()
     * must not call Transit. The certificate is kept until the key pair changes.
     */
    private static void generateCertificateIfRequested(ProtectedKeyField field, RealmModel realm, ComponentModel model,
            PublicKey publicKey, Family family) {
        if (!Boolean.parseBoolean(model.get(Attributes.EC_GENERATE_CERTIFICATE_KEY))
                || model.get(Attributes.CERTIFICATE_KEY) != null) {
            return;
        }
        PrivateKey privateKey;
        if (field.isEncrypted(model)) {
            privateKey = field.decryptForValidation(model, family.decoder());
        } else {
            try {
                privateKey = decodePrivateKey(model.get(field.name()), family);
            } catch (GeneralSecurityException | RuntimeException e) {
                throw new ComponentValidationException("Failed to decode private key: " + e.getMessage(), e);
            }
        }
        try {
            X509Certificate certificate = CertificateUtils.generateV1SelfSignedCertificate(
                    new KeyPair(publicKey, privateKey), realm.getName());
            model.put(Attributes.CERTIFICATE_KEY, Base64.getEncoder().encodeToString(certificate.getEncoded()));
        } catch (GeneralSecurityException | RuntimeException e) {
            throw new ComponentValidationException("Failed to generate certificate: " + e.getMessage(), e);
        }
    }

    private static PrivateKey decodePrivateKey(String base64, Family family) throws GeneralSecurityException {
        return KeyFactory.getInstance(family.keyAlgorithm)
                .generatePrivate(new PKCS8EncodedKeySpec(Base64.getMimeDecoder().decode(base64)));
    }

    static PrivateKey decodeDecrypted(String base64, Family family) {
        try {
            return decodePrivateKey(base64, family);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Failed to decode decrypted private key: " + e.getMessage(), e);
        }
    }
}
