package io.github.nordix.keycloak.services.keys;

import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Function;

import org.jboss.logging.Logger;
import org.keycloak.Config;

import io.github.nordix.baoclient.AuthenticatedBaoClient;

/**
 * Encrypts and decrypts realm key material with Transit for all protected key providers.
 *
 * The Transit associated data is the constant "keycloak-realm-key:v1". It separates realm key ciphertext from
 * ciphertext of other purposes, such as OTP secrets. It does not bind the ciphertext to a realm or kid, so realm
 * import with new IDs keeps working. Decrypted keys are cached only in this class, never in ComponentModel notes, and
 * the cache never expires.
 *
 * Options use the same provider-level form as the vault module, for example
 * {@code --spi-keys--secrets-provider--address}. They are the connection and authentication options of
 * {@link AuthenticatedBaoClient}, transit-mount (default "transit") and transit-key (default "keycloak-realm-keys").
 * The operator creates the Transit key; Keycloak only encrypts and decrypts with it.
 */
public final class TransitKeyProtection {

    private static Logger logger = Logger.getLogger(TransitKeyProtection.class);

    /** Scope of the options in the keys SPI. No key provider has this ID. */
    public static final String CONFIG_PROVIDER = "secrets-provider";

    private static final String OPTION_PREFIX = "--spi-keys--" + CONFIG_PROVIDER + "--";

    private static final byte[] AAD = "keycloak-realm-key:v1".getBytes(StandardCharsets.UTF_8);

    private static volatile TransitKeyProtection instance;

    private final AuthenticatedBaoClient client;
    private final String mount;
    private final String keyName;
    private final Map<String, Object> cache = new ConcurrentHashMap<>();

    TransitKeyProtection(AuthenticatedBaoClient client, String mount, String keyName) {
        this.client = client;
        this.mount = mount;
        this.keyName = keyName;
    }

    /** Created on first use because the postInit order of the factories is not guaranteed. */
    public static TransitKeyProtection get() {
        TransitKeyProtection result = instance;
        if (result == null) {
            synchronized (TransitKeyProtection.class) {
                result = instance;
                if (result == null) {
                    result = fromConfig(Config.scope("keys", CONFIG_PROVIDER));
                    instance = result;
                }
            }
        }
        return result;
    }

    private static TransitKeyProtection fromConfig(Config.Scope scope) {
        AuthenticatedBaoClient client = AuthenticatedBaoClient.fromOptions(scope::get, OPTION_PREFIX);
        String mount = scope.get("transit-mount", "transit");
        String keyName = scope.get("transit-key", "keycloak-realm-keys");
        logger.infof("Realm key protection: %s mount=%s transitKey=%s", client.describe(), mount, keyName);
        return new TransitKeyProtection(client, mount, keyName);
    }

    /** Transit key for new ciphertext. Existing ciphertext is decrypted with the key name stored next to it. */
    public String keyName() {
        return keyName;
    }

    public String encrypt(String transitKey, String plaintext) {
        return client.call(c -> c.transitEncrypt(mount, transitKey, plaintext.getBytes(StandardCharsets.UTF_8),
                AAD.clone()));
    }

    /**
     * The decoded value is cached by Transit key and ciphertext, so every caller of a ciphertext must use the same
     * decoder. The cache survives realm cache invalidation, which drops the keys decoded by Keycloak.
     */
    @SuppressWarnings("unchecked")
    public <T> T decrypt(String transitKey, String ciphertext, Function<String, T> decoder) {
        return (T) cache.computeIfAbsent(transitKey + "|" + ciphertext, k -> {
            byte[] plaintext = client.call(c -> c.transitDecrypt(mount, transitKey, ciphertext, AAD.clone()));
            return decoder.apply(new String(plaintext, StandardCharsets.UTF_8));
        });
    }
}
