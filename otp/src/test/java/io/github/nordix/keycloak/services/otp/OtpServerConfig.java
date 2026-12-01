package io.github.nordix.keycloak.services.otp;

import org.keycloak.testframework.server.KeycloakServerConfig;
import org.keycloak.testframework.server.KeycloakServerConfigBuilder;

/**
 * Keycloak test server with the OTP provider from this project and its Transit options.
 *
 * Tests that create OTP credentials need an OpenBao with Transit enabled, by default a throwaway dev server:
 * <pre>
 * bao server -dev -dev-root-token-id=root -dev-listen-address=127.0.0.1:18300
 * BAO_ADDR=http://127.0.0.1:18300 BAO_TOKEN=root bao secrets enable transit
 * </pre>
 * Overrides: environment variables OPENBAO_ADDR and OPENBAO_TOKEN (e.g. the kind OpenBao with Transit
 * enabled: http://127.0.0.127:8200 and its root token).
 *
 * Shared by all test classes so the framework reuses one server.
 */
public class OtpServerConfig implements KeycloakServerConfig {

    static final String OPENBAO_ADDR = System.getenv().getOrDefault("OPENBAO_ADDR", "http://127.0.0.1:18300");

    static final String OPENBAO_TOKEN = System.getenv().getOrDefault("OPENBAO_TOKEN", "root");

    /** Small value so that tests see a new seed after a few credentials. */
    static final int SEED_MAX_USES = 2;

    @Override
    public KeycloakServerConfigBuilder configure(KeycloakServerConfigBuilder config) {
        config.dependencyCurrentProject();
        config.option("spi-credential--secrets-provider--address", OPENBAO_ADDR);
        config.option("spi-credential--secrets-provider--auth-method", "token");
        config.option("spi-credential--secrets-provider--token", OPENBAO_TOKEN);
        config.option("spi-credential--secrets-provider--transit-key", "otp-%realm-id%");
        config.option("spi-credential--secrets-provider--seed-max-uses", String.valueOf(SEED_MAX_USES));
        config.log().categoryLevel("io.github.nordix.keycloak", "DEBUG");
        return config;
    }
}
