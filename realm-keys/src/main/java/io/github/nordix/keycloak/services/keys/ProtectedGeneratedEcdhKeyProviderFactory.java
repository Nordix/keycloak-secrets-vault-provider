package io.github.nordix.keycloak.services.keys;

import org.keycloak.keys.GeneratedEcdhKeyProviderFactory;

/**
 * Replaces the built-in "ecdh-generated" key provider factory (same provider ID).
 *
 * Current stage: pass-through to the built-in implementation; encryption not implemented yet.
 */
public class ProtectedGeneratedEcdhKeyProviderFactory extends GeneratedEcdhKeyProviderFactory {

    @Override
    public int order() {
        // Not required (a factory outside org.keycloak wins a tie), set for explicitness.
        return 1;
    }
}
