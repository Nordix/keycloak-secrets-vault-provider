package io.github.nordix.keycloak.services.otp;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.keycloak.credential.CredentialProvider;
import org.keycloak.testframework.annotations.KeycloakIntegrationTest;
import org.keycloak.testframework.remote.runonserver.InjectRunOnServer;
import org.keycloak.testframework.remote.runonserver.RunOnServerClient;

/**
 * Verifies that our factory replaces the built-in "keycloak-otp" credential provider factory.
 */
@KeycloakIntegrationTest(config = OtpServerConfig.class)
public class ProtectedOTPCredentialProviderFactoryTest {

    private static final String PROVIDER_ID = "keycloak-otp";

    @InjectRunOnServer(permittedPackages = "io.github.nordix.keycloak.services.otp")
    RunOnServerClient runOnServer;

    @Test
    public void overrideReplacesBuiltInFactory() {
        String factory = runOnServer.fetchString(session -> session.getKeycloakSessionFactory()
                .getProviderFactory(CredentialProvider.class, PROVIDER_ID).getClass().getName());
        Assertions.assertEquals(ProtectedOTPCredentialProviderFactory.class.getName(), factory);
    }

    @Test
    public void sessionReturnsOurProvider() {
        // Same lookup as OTPFormAuthenticator, ValidateOTP, ResetOTP and UpdateTotp, which cast the result
        // to OTPCredentialProvider.
        String provider = runOnServer.fetchString(session -> session.getProvider(CredentialProvider.class, PROVIDER_ID)
                .getClass().getName());
        Assertions.assertEquals(ProtectedOTPCredentialProvider.class.getName(), provider);
    }
}
