package io.github.nordix.keycloak.services.keys;

import org.keycloak.keys.GeneratedRsaEncKeyProviderFactory;

/**
 * Replaces the built-in "rsa-enc-generated" key provider factory (same provider ID).
 *
 * Current stage: pass-through to the built-in implementation; encryption not implemented yet.
 */
public class ProtectedGeneratedRsaEncKeyProviderFactory extends GeneratedRsaEncKeyProviderFactory {

    @Override
    public int order() {
        // Not required (a factory outside org.keycloak wins a tie), set for explicitness.
        return 1;
    }
}
