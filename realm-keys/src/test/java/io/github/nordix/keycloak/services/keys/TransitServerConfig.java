package io.github.nordix.keycloak.services.keys;

import org.keycloak.testframework.server.KeycloakServerConfig;
import org.keycloak.testframework.server.KeycloakServerConfigBuilder;

/**
 * Keycloak test server with the realm-keys providers and Transit options.
 *
 * Requires a throwaway OpenBao dev server with Transit enabled (all realms, including master at boot,
 * get encrypted keys):
 * <pre>
 * bao server -dev -dev-root-token-id=root -dev-listen-address=127.0.0.1:18300
 * BAO_ADDR=http://127.0.0.1:18300 BAO_TOKEN=root bao secrets enable transit
 * </pre>
 * Overrides: environment variables OPENBAO_ADDR and OPENBAO_TOKEN (e.g. the kind OpenBao with Transit
 * enabled: http://127.0.0.127:8200 and its root token).
 *
 * Shared by all test classes so the framework reuses one server.
 */
public class TransitServerConfig implements KeycloakServerConfig {

    static final String OPENBAO_ADDR = System.getenv().getOrDefault("OPENBAO_ADDR", "http://127.0.0.1:18300");

    static final String OPENBAO_TOKEN = System.getenv().getOrDefault("OPENBAO_TOKEN", "root");

    /** Transit key per realm (decision Q8 template). */
    static final String TRANSIT_KEY_TEMPLATE = "realm-keys-%realm-id%";

    @Override
    public KeycloakServerConfigBuilder configure(KeycloakServerConfigBuilder config) {
        config.dependencyCurrentProject();
        config.option("spi-keys--secrets-provider--address", OPENBAO_ADDR);
        config.option("spi-keys--secrets-provider--auth-method", "token");
        config.option("spi-keys--secrets-provider--token", OPENBAO_TOKEN);
        config.option("spi-keys--secrets-provider--transit-key", TRANSIT_KEY_TEMPLATE);
        config.log()
                .categoryLevel("io.github.nordix.keycloak", "INFO")
                .categoryLevel("org.keycloak.keys", "DEBUG");
        return config;
    }
}
