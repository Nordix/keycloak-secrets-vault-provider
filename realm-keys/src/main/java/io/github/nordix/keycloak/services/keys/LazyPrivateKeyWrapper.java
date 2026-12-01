package io.github.nordix.keycloak.services.keys;

import java.security.Key;
import java.util.function.Supplier;

import org.keycloak.crypto.KeyWrapper;

/**
 * KeyWrapper whose private key is resolved on use (Transit decrypt through {@link TransitKeyProtection} cache).
 *
 * Public key, certificate and kid are available without decryption, so JWKS, token verification and the
 * admin keys listing do not call Transit. Only signing / decryption calls {@link #getPrivateKey()}.
 */
public class LazyPrivateKeyWrapper extends KeyWrapper {

    private final Supplier<Key> privateKeySupplier;

    /** Copies all metadata from {@code source}, whose private key must be unset. */
    public LazyPrivateKeyWrapper(KeyWrapper source, Supplier<Key> privateKeySupplier) {
        this.privateKeySupplier = privateKeySupplier;
        setProviderId(source.getProviderId());
        setProviderPriority(source.getProviderPriority());
        setKid(source.getKid());
        setAlgorithm(source.getAlgorithm());
        setType(source.getType());
        setUse(source.getUse());
        setStatus(source.getStatus());
        setPublicKey(source.getPublicKey());
        setCertificate(source.getCertificate());
        setCertificateChain(source.getCertificateChain());
        setIsDefaultClientCertificate(source.isDefaultClientCertificate());
        setCurve(source.getCurve());
    }

    @Override
    public Key getPrivateKey() {
        return privateKeySupplier.get();
    }

    /** KeyWrapper.cloneKey copies the private key field directly; resolve it so the clone can sign. */
    @Override
    public KeyWrapper cloneKey() {
        KeyWrapper clone = super.cloneKey();
        clone.setPrivateKey(getPrivateKey());
        return clone;
    }
}
