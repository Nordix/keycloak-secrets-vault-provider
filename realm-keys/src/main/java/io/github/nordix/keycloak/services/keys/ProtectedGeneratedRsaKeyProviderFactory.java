package io.github.nordix.keycloak.services.keys;

import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPublicKey;

import org.keycloak.Config;
import org.keycloak.common.util.KeyUtils;
import org.keycloak.common.util.PemUtils;
import org.keycloak.component.ComponentModel;
import org.keycloak.component.ComponentValidationException;
import org.keycloak.crypto.KeyUse;
import org.keycloak.crypto.KeyWrapper;
import org.keycloak.keys.AbstractRsaKeyProvider;
import org.keycloak.keys.Attributes;
import org.keycloak.keys.GeneratedRsaKeyProviderFactory;
import org.keycloak.keys.KeyProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.provider.ConfigurationValidationHelper;

/**
 * Replaces the built-in "rsa-generated" key provider factory (same provider ID).
 *
 * The private key is stored as Transit ciphertext (constant associated data, see {@link TransitKeyProtection}). The certificate and kid stay
 * cleartext, so the public part is available without Transit. Cleartext private keys (written before the
 * provider was installed) are still read (dual-read) and are encrypted on the next validateConfiguration,
 * e.g. by {@link RealmKeysMigration}.
 */
public class ProtectedGeneratedRsaKeyProviderFactory extends GeneratedRsaKeyProviderFactory {

    private static final String SENSITIVE_FIELD = Attributes.PRIVATE_KEY_KEY;

    /** Same default as the parent class, which keeps its copy private. */
    private int defaultKeySize = 2048;

    @Override
    public void init(Config.Scope config) {
        super.init(config);
        defaultKeySize = config.getInt(Attributes.KEY_SIZE_KEY, 2048);
    }

    @Override
    public KeyProvider create(KeycloakSession session, ComponentModel model) {
        if (model.getConfig().get(Attributes.KEY_USE) == null) {
            // Same backward compatibility default as GeneratedRsaKeyProviderFactory.create.
            model.put(Attributes.KEY_USE, KeyUse.SIG.name());
        }
        return new AbstractRsaKeyProvider(session.getContext().getRealm(), model) {
            @Override
            public KeyWrapper loadKey(RealmModel realm, ComponentModel m) {
                if (!ProtectedKeyFields.isEncrypted(m)) {
                    return super.loadKey(realm, m); // cleartext: stock behavior
                }
                return loadEncryptedKey(realm, m);
            }

            private KeyWrapper loadEncryptedKey(RealmModel realm, ComponentModel m) {
                X509Certificate certificate = PemUtils.decodeCertificate(m.get(Attributes.CERTIFICATE_KEY));
                PublicKey publicKey = certificate.getPublicKey();
                KeyUse keyUse = KeyUse.valueOf(m.get(Attributes.KEY_USE, KeyUse.SIG.name()).toUpperCase());
                KeyWrapper metadata = createKeyWrapper(new KeyPair(publicKey, null), certificate, keyUse);

                String realmId = realm.getId();
                String kid = metadata.getKid();
                String transitKey = m.get(TransitKeyProtection.TRANSIT_KEY_FIELD);
                String ciphertext = m.get(SENSITIVE_FIELD);
                return new LazyPrivateKeyWrapper(metadata, () -> TransitKeyProtection.get()
                        .decrypt(transitKey, realmId, kid, ciphertext, pem -> decodeMatching(pem, publicKey)));
            }
        };
    }

    @Override
    public void validateConfiguration(KeycloakSession session, RealmModel realm, ComponentModel model)
            throws ComponentValidationException {
        if (ProtectedKeyFields.isEncrypted(model)) {
            // Size check from the certificate instead of decoding the private key: no Transit call on admin edits.
            X509Certificate certificate = PemUtils.decodeCertificate(model.get(Attributes.CERTIFICATE_KEY));
            int currentSize = ((RSAPublicKey) certificate.getPublicKey()).getModulus().bitLength();
            int size = model.get(Attributes.KEY_SIZE_KEY, defaultKeySize);
            if (currentSize == size) {
                // Same checks as AbstractRsaKeyProviderFactory + AbstractGeneratedRsaKeyProviderFactory.
                ConfigurationValidationHelper.check(model)
                        .checkLong(Attributes.PRIORITY_PROPERTY, false)
                        .checkBoolean(Attributes.ENABLED_PROPERTY, false)
                        .checkBoolean(Attributes.ACTIVE_PROPERTY, false)
                        .checkList(Attributes.KEY_SIZE_PROPERTY.get(), false);
                return;
            }
            // Key size changed: let the parent generate a new key pair (stock behavior), then encrypt it.
            model.getConfig().remove(Attributes.PRIVATE_KEY_KEY);
            model.getConfig().remove(Attributes.CERTIFICATE_KEY);
            model.getConfig().remove(TransitKeyProtection.TRANSIT_KEY_FIELD);
        }

        super.validateConfiguration(session, realm, model);
        encryptPrivateKey(realm, model);
    }

    /** Replaces the cleartext private key in the model with Transit ciphertext. Fails if Transit fails (Q11). */
    private void encryptPrivateKey(RealmModel realm, ComponentModel model) {
        String pem = model.get(SENSITIVE_FIELD);
        X509Certificate certificate = PemUtils.decodeCertificate(model.get(Attributes.CERTIFICATE_KEY));
        String kid = model.get(Attributes.KID_KEY) != null
                ? model.get(Attributes.KID_KEY) : KeyUtils.createKeyId(certificate.getPublicKey());
        TransitKeyProtection protection = TransitKeyProtection.get();
        String transitKey = protection.keyNameFor(realm);
        try {
            model.put(SENSITIVE_FIELD, protection.encrypt(transitKey, realm.getId(), kid, pem));
            model.put(TransitKeyProtection.TRANSIT_KEY_FIELD, transitKey);
        } catch (RuntimeException e) {
            throw new ComponentValidationException("Failed to encrypt private key: " + e.getMessage(), e);
        }
    }

    /** Decodes the decrypted PEM and checks that it belongs to the stored certificate (decision Q5). */
    private static PrivateKey decodeMatching(String pem, PublicKey expected) {
        PrivateKey privateKey = PemUtils.decodePrivateKey(pem);
        if (!KeyUtils.extractPublicKey(privateKey).equals(expected)) {
            throw new IllegalStateException("Decrypted private key does not match the certificate");
        }
        return privateKey;
    }

    @Override
    public int order() {
        // Not required (a factory outside org.keycloak wins a tie), set for explicitness.
        return 1;
    }
}
