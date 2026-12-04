package io.github.nordix.keycloak.services.keys;

import java.util.Map;
import java.util.function.Function;
import java.util.function.Supplier;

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
final class ProtectedField {

    static final ProtectedField PRIVATE_KEY = new ProtectedField(Attributes.PRIVATE_KEY_KEY);
    static final ProtectedField SECRET = new ProtectedField(Attributes.SECRET_KEY);
    static final ProtectedField ECDSA_PRIVATE_KEY = new ProtectedField(
            GeneratedEcdsaKeyProviderFactory.ECDSA_PRIVATE_KEY_KEY);
    // The EdDSA field name constant is protected in AbstractEddsaKeyProviderFactory.
    static final ProtectedField EDDSA_PRIVATE_KEY = new ProtectedField("eddsaPrivateKey");
    static final ProtectedField ECDH_PRIVATE_KEY = new ProtectedField(
            GeneratedEcdhKeyProviderFactory.ECDH_PRIVATE_KEY_KEY);

    private static final Map<String, ProtectedField> BY_PROVIDER = Map.of(
            "rsa-generated", PRIVATE_KEY,
            "rsa-enc-generated", PRIVATE_KEY,
            "hmac-generated", SECRET,
            "aes-generated", SECRET,
            "ecdsa-generated", ECDSA_PRIVATE_KEY,
            "eddsa-generated", EDDSA_PRIVATE_KEY,
            "ecdh-generated", ECDH_PRIVATE_KEY);

    /** Name of the Transit key that encrypted the value, resolved from the key name template at encryption time. */
    static final String TRANSIT_KEY_FIELD = "secretsProviderTransitKey";

    private static final String CIPHERTEXT_PREFIX = "vault:v";

    private final String name;

    private ProtectedField(String name) {
        this.name = name;
    }

    /** Returns null if the provider is not protected. */
    static ProtectedField forProvider(String providerId) {
        return BY_PROVIDER.get(providerId);
    }

    /** Returns null if the component is not of a protected type. */
    static ProtectedField of(ComponentModel model) {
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
        TransitKeyProtection protection = TransitKeyProtection.get();
        String transitKey = protection.keyName();
        try {
            model.put(name, protection.encrypt(transitKey, model.get(name)));
            model.put(TRANSIT_KEY_FIELD, transitKey);
        } catch (RuntimeException e) {
            throw new ComponentValidationException("Failed to encrypt key material: " + e.getMessage(), e);
        }
    }

    /**
     * The returned supplier calls Transit only when it is invoked. The decoded value is cached by
     * {@link TransitKeyProtection#decrypt}.
     */
    <T> Supplier<T> decryptor(ComponentModel model, Function<String, T> decoder) {
        String transitKey = model.get(TRANSIT_KEY_FIELD);
        String ciphertext = model.get(name);
        return () -> TransitKeyProtection.get().decrypt(transitKey, ciphertext, decoder);
    }

    /** The parent factories generate a new key when the field is missing. */
    void remove(ComponentModel model) {
        model.getConfig().remove(name);
        model.getConfig().remove(TRANSIT_KEY_FIELD);
    }
}
