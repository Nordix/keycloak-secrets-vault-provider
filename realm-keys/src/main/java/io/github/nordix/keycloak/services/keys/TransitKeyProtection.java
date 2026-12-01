package io.github.nordix.keycloak.services.keys;

import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Function;
import java.util.function.Supplier;

import org.jboss.logging.Logger;
import org.keycloak.Config;
import org.keycloak.models.RealmModel;

import io.github.nordix.baoclient.AuthenticatedBaoClient;

/**
 * Encrypts and decrypts realm key material with Transit, shared by all protected factories.
 *
 * Transit associated data is the constant "keycloak-realm-key:v1" (decision Q13 revised): it separates realm key
 * ciphertext from other purposes (e.g. OTP) but does not bind it to a realm or kid, so realm import with new IDs
 * keeps working. Realm isolation comes from the Transit key name. Decrypted keys are cached in this class only
 * (decision: lazy KeyWrapper, plaintext not stored in ComponentModel notes).
 *
 * Options (provider-level form like the vault jar), e.g. {@code --spi-keys--secrets-provider--address}:
 * connection and auth options of {@link AuthenticatedBaoClient} (address, ca-certificate-file, timeouts,
 * auth-method, service-account-file, role, token), transit-mount (default transit), transit-key (template,
 * %realm% / %realm-id%, decision Q8).
 *
 * PoC limitations: cache never expires (refresh policy Q6/Q7 not implemented), no batching.
 */
public final class TransitKeyProtection {

    private static final Logger logger = Logger.getLogger(TransitKeyProtection.class);

    /** Component config field storing the resolved Transit key name used for the ciphertext. */
    public static final String TRANSIT_KEY_FIELD = "secretsProviderTransitKey";

    private static final byte[] AAD = "keycloak-realm-key:v1".getBytes(StandardCharsets.UTF_8);

    private static volatile TransitKeyProtection instance;

    private final AuthenticatedBaoClient client;
    private final String mount;
    private final String keyNameTemplate;
    private final Map<String, Object> cache = new ConcurrentHashMap<>();

    /** Transit call statistics, read by tests. */
    public final Stats encryptStats = new Stats();
    public final Stats decryptStats = new Stats();

    TransitKeyProtection(AuthenticatedBaoClient client, String mount, String keyNameTemplate) {
        this.client = client;
        this.mount = mount;
        this.keyNameTemplate = keyNameTemplate;
    }

    /** Pseudo provider ID of the option scope: {@code --spi-keys--secrets-provider--<option>}, like the vault jar. */
    public static final String CONFIG_PROVIDER = "secrets-provider";

    private static final String OPTION_PREFIX = "--spi-keys--" + CONFIG_PROVIDER + "--";

    /** Number of OpenBao logins (test support). */
    public long logins() {
        return client.logins();
    }

    /** Instance configured from {@code Config.scope("keys", "secrets-provider")}; created on first use (factory postInit order is not guaranteed). */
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
        String template = scope.get("transit-key", "keycloak-realm-keys");
        logger.infof("Realm key protection: %s mount=%s transitKey=%s", client.describe(), mount, template);
        return new TransitKeyProtection(client, mount, template);
    }

    /** Transit key name for new ciphertext of the realm. */
    public String keyNameFor(RealmModel realm) {
        return keyNameTemplate.replace("%realm-id%", realm.getId()).replace("%realm%", realm.getName());
    }

    /** Encrypts key material of a key with the given kid in the realm. */
    public String encrypt(String transitKey, String realmId, String kid, String plaintext) {
        return encryptStats.time(() -> client.call(c -> c.transitEncrypt(mount, transitKey,
                plaintext.getBytes(StandardCharsets.UTF_8), associatedData(realmId, kid))));
    }

    /**
     * Decrypts and decodes key material, cached by Transit key + associated data + ciphertext.
     * The cache survives realm cache invalidation, which drops Keycloak's own decoded keys.
     */
    @SuppressWarnings("unchecked")
    public <T> T decrypt(String transitKey, String realmId, String kid, String ciphertext, Function<String, T> decoder) {
        String cacheKey = transitKey + "|" + realmId + "|" + kid + "|" + ciphertext;
        return (T) cache.computeIfAbsent(cacheKey,
                k -> decoder.apply(decryptUncached(transitKey, realmId, kid, ciphertext)));
    }

    /** Decrypts without the cache. */
    public String decryptUncached(String transitKey, String realmId, String kid, String ciphertext) {
        byte[] plaintext = decryptStats.time(
                () -> client.call(c -> c.transitDecrypt(mount, transitKey, ciphertext, associatedData(realmId, kid))));
        return new String(plaintext, StandardCharsets.UTF_8);
    }

    /** Test support: drop all cached plaintext keys. */
    public void clearCache() {
        cache.clear();
    }

    /**
     * Transit associated data: a constant per purpose (decision Q13 revised 2026-12-01). Not bound to realm ID or
     * kid, so ciphertext survives realm import with new IDs; realmId and kid are kept in the signature for callers.
     */
    static byte[] associatedData(String realmId, String kid) {
        return AAD.clone();
    }

    /** Count and total duration of calls, including failed ones. */
    public static class Stats {
        private final AtomicLong count = new AtomicLong();
        private final AtomicLong nanos = new AtomicLong();

        <T> T time(Supplier<T> call) {
            long start = System.nanoTime();
            try {
                return call.get();
            } finally {
                count.incrementAndGet();
                nanos.addAndGet(System.nanoTime() - start);
            }
        }

        public long count() {
            return count.get();
        }

        public double averageMillis() {
            long c = count.get();
            return c == 0 ? 0 : nanos.get() / 1e6 / c;
        }

        public void reset() {
            count.set(0);
            nanos.set(0);
        }

        @Override
        public String toString() {
            return String.format("count=%d avg=%.2fms", count(), averageMillis());
        }
    }
}
