package io.github.nordix.keycloak.services.keys;

import org.keycloak.keys.GeneratedAesKeyProviderFactory;

/**
 * Replaces the built-in "aes-generated" key provider factory (same provider ID).
 *
 * Current stage: pass-through to the built-in implementation; encryption not implemented yet.
 */
public class ProtectedGeneratedAesKeyProviderFactory extends GeneratedAesKeyProviderFactory {

    @Override
    public int order() {
        // Not required (a factory outside org.keycloak wins a tie), set for explicitness.
        return 1;
    }
}
