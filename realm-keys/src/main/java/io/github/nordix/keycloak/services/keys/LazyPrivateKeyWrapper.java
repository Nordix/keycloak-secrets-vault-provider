package io.github.nordix.keycloak.services.keys;

import java.security.Key;
import java.util.function.Supplier;

import org.keycloak.crypto.KeyWrapper;

/**
 * KeyWrapper that decrypts the private key when it is used. The public key, certificate and kid are set directly,
 * so JWKS, token verification and the admin keys listing do not call Transit.
 */
public class LazyPrivateKeyWrapper extends KeyWrapper {

    private final Supplier<? extends Key> privateKeySupplier;

    /** {@code source} provides the metadata and must not contain the private key. */
    public LazyPrivateKeyWrapper(KeyWrapper source, Supplier<? extends Key> privateKeySupplier) {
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

    /** KeyWrapper.cloneKey copies the private key field directly, so the clone needs the decrypted key. */
    @Override
    public KeyWrapper cloneKey() {
        KeyWrapper clone = super.cloneKey();
        clone.setPrivateKey(getPrivateKey());
        return clone;
    }
}
