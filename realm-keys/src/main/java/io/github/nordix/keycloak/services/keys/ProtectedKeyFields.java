package io.github.nordix.keycloak.services.keys;

import java.util.Map;

import org.keycloak.component.ComponentModel;
import org.keycloak.keys.Attributes;

/**
 * The protected key provider types and the config field that holds their key material.
 */
public final class ProtectedKeyFields {

    /** Protected provider ID -> config field holding key material. */
    public static final Map<String, String> SENSITIVE_FIELDS = Map.of(
            "rsa-generated", Attributes.PRIVATE_KEY_KEY,
            "rsa-enc-generated", Attributes.PRIVATE_KEY_KEY,
            "hmac-generated", Attributes.SECRET_KEY,
            "aes-generated", Attributes.SECRET_KEY,
            "ecdsa-generated", "ecdsaPrivateKey",
            "eddsa-generated", "eddsaPrivateKey",
            "ecdh-generated", "ecdhPrivateKey");

    /** Prefix of OpenBao / Vault Transit ciphertext. */
    static final String CIPHERTEXT_PREFIX = "vault:v";

    private ProtectedKeyFields() {
    }

    /** True if the component is one of the protected generated key types. */
    public static boolean isProtectedType(ComponentModel model) {
        return SENSITIVE_FIELDS.containsKey(model.getProviderId());
    }

    /** True if the component's sensitive field holds Transit ciphertext. */
    public static boolean isEncrypted(ComponentModel model) {
        String value = model.get(SENSITIVE_FIELDS.get(model.getProviderId()));
        return value != null && value.startsWith(CIPHERTEXT_PREFIX);
    }
}
