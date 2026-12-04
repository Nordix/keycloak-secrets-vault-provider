package io.github.nordix.keycloak.services.otp;

import org.keycloak.credential.OTPCredentialProviderFactory;
import org.keycloak.models.KeycloakSession;

/**
 * Replaces the built-in "keycloak-otp" credential provider factory, which has the same provider ID.
 */
public class ProtectedOTPCredentialProviderFactory extends OTPCredentialProviderFactory {

    @Override
    public ProtectedOTPCredentialProvider create(KeycloakSession session) {
        return new ProtectedOTPCredentialProvider(session);
    }

    @Override
    public int order() {
        return 1;
    }
}
