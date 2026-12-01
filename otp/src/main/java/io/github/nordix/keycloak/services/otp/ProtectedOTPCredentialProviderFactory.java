package io.github.nordix.keycloak.services.otp;

import org.keycloak.credential.OTPCredentialProviderFactory;
import org.keycloak.models.KeycloakSession;

/**
 * Replaces the built-in "keycloak-otp" credential provider factory (same provider ID).
 *
 * Stores OTP secrets encrypted, see {@link ProtectedOTPCredentialProvider} and {@link OtpSecretProtection}.
 */
public class ProtectedOTPCredentialProviderFactory extends OTPCredentialProviderFactory {

    @Override
    public ProtectedOTPCredentialProvider create(KeycloakSession session) {
        return new ProtectedOTPCredentialProvider(session);
    }

    @Override
    public int order() {
        // Not required (a factory outside org.keycloak wins a tie), set for explicitness.
        return 1;
    }
}
