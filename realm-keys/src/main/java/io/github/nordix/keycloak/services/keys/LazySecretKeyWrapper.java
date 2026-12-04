package io.github.nordix.keycloak.services.keys;

import java.util.function.Supplier;

import javax.crypto.SecretKey;

import org.keycloak.crypto.KeyWrapper;

/**
 * KeyWrapper that decrypts the HMAC or AES secret key when it is used. The kid, algorithm and status are available
 * without calling Transit, for example for the admin keys listing.
 */
public class LazySecretKeyWrapper extends KeyWrapper {

    private final Supplier<SecretKey> secretKeySupplier;

    public LazySecretKeyWrapper(Supplier<SecretKey> secretKeySupplier) {
        this.secretKeySupplier = secretKeySupplier;
    }

    @Override
    public SecretKey getSecretKey() {
        return secretKeySupplier.get();
    }

    /** KeyWrapper.cloneKey copies the secret key field directly, so the clone needs the decrypted key. */
    @Override
    public KeyWrapper cloneKey() {
        KeyWrapper clone = super.cloneKey();
        clone.setSecretKey(getSecretKey());
        return clone;
    }
}
