package io.github.nordix.keycloak.services.keys;

import java.util.Map;
import java.util.function.Supplier;

import org.jboss.logging.Logger;
import org.keycloak.component.ComponentModel;
import org.keycloak.component.ComponentValidationException;
import org.keycloak.keys.Attributes;
import org.keycloak.keys.GeneratedEcdhKeyProviderFactory;
import org.keycloak.keys.GeneratedEcdsaKeyProviderFactory;

/**
 * Component config field that holds the key material of a protected provider, such as "privateKey" of
 * "rsa-generated". The value is Transit ciphertext ("vault:v1:...") and the name of the Transit key is stored in
 * {@link #TRANSIT_KEY_FIELD}. Cleartext values written before the provider was installed are still read. They are
 * encrypted on the next validateConfiguration of the component, for example by {@link RealmKeysMigration}.
 */
final class ProtectedKeyField {

    private static final Logger LOGGER = Logger.getLogger(ProtectedKeyField.class);

    static final ProtectedKeyField PRIVATE_KEY = new ProtectedKeyField(Attributes.PRIVATE_KEY_KEY);
    static final ProtectedKeyField SECRET = new ProtectedKeyField(Attributes.SECRET_KEY);
    static final ProtectedKeyField ECDSA_PRIVATE_KEY = new ProtectedKeyField(
            GeneratedEcdsaKeyProviderFactory.ECDSA_PRIVATE_KEY_KEY);
    // The EdDSA field name constant is protected in AbstractEddsaKeyProviderFactory.
    static final ProtectedKeyField EDDSA_PRIVATE_KEY = new ProtectedKeyField("eddsaPrivateKey");
    static final ProtectedKeyField ECDH_PRIVATE_KEY = new ProtectedKeyField(
            GeneratedEcdhKeyProviderFactory.ECDH_PRIVATE_KEY_KEY);

    private static final Map<String, ProtectedKeyField> BY_PROVIDER = Map.of(
            "rsa-generated", PRIVATE_KEY,
            "rsa-enc-generated", PRIVATE_KEY,
            "hmac-generated", SECRET,
            "aes-generated", SECRET,
            "ecdsa-generated", ECDSA_PRIVATE_KEY,
            "eddsa-generated", EDDSA_PRIVATE_KEY,
            "ecdh-generated", ECDH_PRIVATE_KEY);

    /** Name of the Transit key that encrypted the value. See {@link RealmKeyProtection#decrypt} for its use. */
    static final String TRANSIT_KEY_FIELD = "secretsProviderTransitKey";

    private static final String CIPHERTEXT_PREFIX = "vault:v";

    private final String name;

    private ProtectedKeyField(String name) {
        this.name = name;
    }

    /** Returns null if the provider is not protected. */
    static ProtectedKeyField forProvider(String providerId) {
        return BY_PROVIDER.get(providerId);
    }

    /** Returns null if the component is not of a protected type. */
    static ProtectedKeyField of(ComponentModel model) {
        return forProvider(model.getProviderId());
    }

    String name() {
        return name;
    }

    boolean isEncrypted(ComponentModel model) {
        String value = model.get(name);
        return value != null && value.startsWith(CIPHERTEXT_PREFIX);
    }

    /** Throws if Transit fails, so that the component is never saved with the cleartext value. */
    void encrypt(ComponentModel model) {
        RealmKeyProtection protection = RealmKeyProtection.get();
        try {
            model.put(name, protection.encrypt(model.get(name)));
            model.put(TRANSIT_KEY_FIELD, protection.keyName());
        } catch (RuntimeException e) {
            throw new ComponentValidationException("Failed to encrypt key material: " + e.getMessage(), e);
        }
    }

    /**
     * The returned supplier calls Transit only when it is invoked. The decoded value is cached by
     * {@link RealmKeyProtection#decrypt}.
     */
    <T> Supplier<T> decryptor(ComponentModel model, KeyDecoder<T> decoder) {
        String storedKeyName = model.get(TRANSIT_KEY_FIELD);
        String ciphertext = model.get(name);
        String owner = "Key component " + model.getId() + " of realm " + model.getParentId();
        return () -> RealmKeyProtection.get().decrypt(ciphertext, storedKeyName, owner, decoder);
    }

    /**
     * Rejects ciphertext that cannot be used as a key. The admin REST create and realm import store the given config
     * as is, so without this check unusable ciphertext would be saved and fail only when the key is used.
     * An OpenBao outage is not a validation error and is thrown as is.
     */
    <T> T decryptForValidation(ComponentModel model, KeyDecoder<T> decoder) {
        try {
            return decryptor(model, decoder).get();
        } catch (UnusableKeyMaterialException e) {
            LOGGER.warnf("Rejected key component %s of realm %s: %s", model.getName(), model.getParentId(),
                    e.getMessage());
            throw new ComponentValidationException("Failed to decrypt key material", e);
        }
    }

    /** The parent factories generate a new key when the field is missing. */
    void remove(ComponentModel model) {
        model.getConfig().remove(name);
        model.getConfig().remove(TRANSIT_KEY_FIELD);
    }
}
