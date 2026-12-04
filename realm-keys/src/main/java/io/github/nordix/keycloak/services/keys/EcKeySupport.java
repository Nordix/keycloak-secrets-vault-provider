package io.github.nordix.keycloak.services.keys;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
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
 * Shared logic of the protected "ecdsa-generated", "ecdh-generated" and "eddsa-generated" factories.
 *
 * The private key (base64 PKCS#8 DER) is stored as Transit ciphertext and the public key (base64 X.509 DER) as
 * cleartext. The validateConfiguration of the parent factories reads only the public key, so it works unchanged on
 * encrypted components.
 */
final class EcKeySupport {

    private static final SecureRandom RANDOM = new SecureRandom();

    enum Family {
        EC("EC", "SHA256withECDSA"),
        EDDSA("EdDSA", "EdDSA");

        final String keyAlgorithm;
        final String signatureAlgorithm;

        Family(String keyAlgorithm, String signatureAlgorithm) {
            this.keyAlgorithm = keyAlgorithm;
            this.signatureAlgorithm = signatureAlgorithm;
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
        PublicKey publicKey = (PublicKey) metadata.getPublicKey();
        return new LazyPrivateKeyWrapper(metadata,
                field.decryptor(model, base64 -> decodeMatching(base64, publicKey, family)));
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
        }
    }

    /**
     * The built-in EC providers generate the self-signed certificate in create() when "ecGenerateCertificate" is set,
     * which needs the private key. create() must not call Transit, so the certificate is generated and stored here,
     * in the base64 DER format of the built-in providers. It is kept until the key pair changes.
     */
    private static void generateCertificateIfRequested(ProtectedKeyField field, RealmModel realm, ComponentModel model,
            PublicKey publicKey, Family family) {
        if (!Boolean.parseBoolean(model.get(Attributes.EC_GENERATE_CERTIFICATE_KEY))
                || model.get(Attributes.CERTIFICATE_KEY) != null) {
            return;
        }
        try {
            PrivateKey privateKey = field.isEncrypted(model)
                    ? field.decryptor(model, base64 -> decodeMatching(base64, publicKey, family)).get()
                    : decodePrivateKey(model.get(field.name()), family);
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

    /**
     * Checks with a test signature that the decrypted private key belongs to the stored public key.
     * JCA has no portable way to derive an EC public key from the private key.
     */
    private static PrivateKey decodeMatching(String base64, PublicKey expected, Family family) {
        try {
            PrivateKey privateKey = decodePrivateKey(base64, family);
            byte[] challenge = new byte[32];
            RANDOM.nextBytes(challenge);
            Signature signer = Signature.getInstance(family.signatureAlgorithm);
            signer.initSign(privateKey);
            signer.update(challenge);
            byte[] signature = signer.sign();
            Signature verifier = Signature.getInstance(family.signatureAlgorithm);
            verifier.initVerify(expected);
            verifier.update(challenge);
            if (!verifier.verify(signature)) {
                throw new IllegalStateException("Decrypted private key does not match the public key");
            }
            return privateKey;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Failed to decode decrypted private key: " + e.getMessage(), e);
        }
    }
}
