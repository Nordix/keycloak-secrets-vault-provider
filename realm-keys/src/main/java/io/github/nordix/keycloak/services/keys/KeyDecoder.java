package io.github.nordix.keycloak.services.keys;

import java.security.PrivateKey;
import java.util.function.Function;

import org.keycloak.common.util.Base64Url;
import org.keycloak.common.util.PemUtils;

import io.github.nordix.keycloak.services.keys.EcKeySupport.Family;

/**
 * Decodes decrypted key material into the type used by one kind of key provider. {@link RealmKeyProtection} caches
 * the decoded value per decoder instance, so only the constants below exist.
 */
final class KeyDecoder<T> {

    static final KeyDecoder<PrivateKey> RSA_PEM = new KeyDecoder<>("PEM RSA private key", PrivateKey.class,
            PemUtils::decodePrivateKey);
    static final KeyDecoder<PrivateKey> EC = new KeyDecoder<>("EC private key", PrivateKey.class,
            base64 -> EcKeySupport.decodeDecrypted(base64, Family.EC));
    static final KeyDecoder<PrivateKey> EDDSA = new KeyDecoder<>("EdDSA private key", PrivateKey.class,
            base64 -> EcKeySupport.decodeDecrypted(base64, Family.EDDSA));
    // Bytes, not a SecretKey: the algorithm of an HMAC or AES key can change without a new secret.
    static final KeyDecoder<byte[]> SECRET_BYTES = new KeyDecoder<>("base64url secret", byte[].class,
            Base64Url::decode);

    private final String name;
    private final Class<T> type;
    private final Function<String, T> decode;

    private KeyDecoder(String name, Class<T> type, Function<String, T> decode) {
        this.name = name;
        this.type = type;
        this.decode = decode;
    }

    /**
     * The message names only the exception class, because JCA and base64 messages can quote parts of the input.
     *
     * @throws UnusableKeyMaterialException if the plaintext is not key material of this kind.
     */
    T decode(String plaintext) {
        T value;
        try {
            value = decode.apply(plaintext);
        } catch (RuntimeException e) {
            throw new UnusableKeyMaterialException("Decrypted value is not a " + name + ": "
                    + e.getClass().getSimpleName(), e);
        }
        if (value == null) {
            throw new UnusableKeyMaterialException("Decrypted value is not a " + name);
        }
        return value;
    }

    T cast(Object value) {
        return type.cast(value);
    }

    @Override
    public String toString() {
        return name;
    }
}
