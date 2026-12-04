package io.github.nordix.keycloak.services.keys;

import java.util.function.Supplier;

import javax.crypto.SecretKey;

import org.keycloak.common.util.Base64Url;
import org.keycloak.common.util.KeyUtils;
import org.keycloak.component.ComponentModel;
import org.keycloak.component.ComponentValidationException;
import org.keycloak.crypto.JavaAlgorithm;
import org.keycloak.crypto.KeyStatus;
import org.keycloak.crypto.KeyUse;
import org.keycloak.crypto.KeyWrapper;
import org.keycloak.keys.Attributes;
import org.keycloak.keys.SecretKeyProviderUtils;

/**
 * Shared logic of the protected "hmac-generated" and "aes-generated" factories.
 *
 * The base64url secret is stored as Transit ciphertext and the kid as cleartext. The parent factory detects a size
 * change by decoding the secret, so the size is stored separately in {@link #SIZE_FIELD}. Unlike RSA and EC keys,
 * there is no public part to check the decrypted secret against.
 */
final class SecretKeySupport {

    static final ProtectedKeyField FIELD = ProtectedKeyField.SECRET;

    /** Size in bytes. Not returned by the admin REST API. */
    static final String SIZE_FIELD = "secretsProviderSecretSize";

    private SecretKeySupport() {
    }

    /**
     * The parent provider constructor (AbstractGeneratedSecretKeyProvider) decodes the secret unless a SecretKey note
     * is present. A placeholder note on a copy of the model stops it from decoding the ciphertext. The placeholder is
     * never returned, since the protected providers override getKeysStream.
     */
    static ComponentModel withoutSecretDecoding(ComponentModel model) {
        ComponentModel copy = new ComponentModel(model);
        copy.setNote(SecretKey.class.getName(), NotLoadedSecretKey.INSTANCE);
        return copy;
    }

    /** Same KeyWrapper as AbstractGeneratedSecretKeyProvider.getKeysStream, but the secret is decrypted on use. */
    static KeyWrapper keyWrapper(ComponentModel model, KeyUse use, String type, String algorithm) {
        String kid = model.get(Attributes.KID_KEY);
        // Cache the decoded bytes, not a SecretKey: the algorithm of the key can change without a new secret.
        Supplier<byte[]> secret = FIELD.decryptor(model, Base64Url::decode);
        String javaAlgorithm = JavaAlgorithm.getJavaAlgorithm(algorithm);

        KeyWrapper key = new LazySecretKeyWrapper(() -> KeyUtils.loadSecretKey(secret.get(), javaAlgorithm));
        key.setProviderId(model.getId());
        key.setProviderPriority(model.get(Attributes.PRIORITY_KEY, 0L));
        key.setKid(kid);
        key.setUse(use);
        key.setType(type);
        key.setAlgorithm(algorithm);
        key.setStatus(KeyStatus.from(model.get(Attributes.ACTIVE_KEY, true), model.get(Attributes.ENABLED_KEY, true)));
        return key;
    }

    /**
     * Same checks as AbstractGeneratedSecretKeyProviderFactory, but the size is read from {@link #SIZE_FIELD} instead
     * of the decoded secret. Returns false if the size changed. The secret is then removed so that the parent factory
     * generates a new one.
     */
    static boolean validateEncrypted(ComponentModel model, int defaultSize) {
        SecretKeyProviderUtils.validateConfiguration(model).checkList(Attributes.SECRET_SIZE_PROPERTY, false);

        int currentSize = currentSize(model);
        int size = model.get(Attributes.SECRET_SIZE_KEY, currentSize);
        if (currentSize != size) {
            FIELD.remove(model);
            model.getConfig().remove(SIZE_FIELD);
            return false;
        }
        if (model.get(Attributes.SECRET_SIZE_KEY) == null && currentSize != defaultSize) {
            model.put(Attributes.SECRET_SIZE_KEY, currentSize);
        }
        return true;
    }

    static void encrypt(ComponentModel model) {
        model.put(SIZE_FIELD, Base64Url.decode(model.get(Attributes.SECRET_KEY)).length);
        FIELD.encrypt(model);
    }

    private static int currentSize(ComponentModel model) {
        String stored = model.get(SIZE_FIELD);
        if (stored != null) {
            try {
                return Integer.parseInt(stored);
            } catch (NumberFormatException e) {
                throw new ComponentValidationException("Invalid " + SIZE_FIELD + ": " + stored, e);
            }
        }
        // The ciphertext was not written by this provider version, for example it was edited in the database.
        try {
            return FIELD.decryptor(model, Base64Url::decode).get().length;
        } catch (RuntimeException e) {
            throw new ComponentValidationException("Failed to decrypt secret: " + e.getMessage(), e);
        }
    }

    private static final class NotLoadedSecretKey implements SecretKey {
        private static final long serialVersionUID = 1L;
        static final NotLoadedSecretKey INSTANCE = new NotLoadedSecretKey();

        @Override
        public String getAlgorithm() {
            throw new IllegalStateException("Encrypted secret key not loaded");
        }

        @Override
        public String getFormat() {
            throw new IllegalStateException("Encrypted secret key not loaded");
        }

        @Override
        public byte[] getEncoded() {
            throw new IllegalStateException("Encrypted secret key not loaded");
        }
    }
}
