package io.github.nordix.keycloak.services.keys;

import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ConcurrentHashMap;

import org.jboss.logging.Logger;
import org.keycloak.Config;

import io.github.nordix.baoclient.AuthenticatedBaoClient;
import io.github.nordix.baoclient.BaoClient;
import io.github.nordix.baoclient.BaoPaths;
import io.github.nordix.baoclient.InvalidOptionException;

/**
 * Encrypts and decrypts realm key material with Transit for all protected key providers. The operator creates the
 * Transit key; Keycloak only encrypts and decrypts with it.
 */
public final class RealmKeyProtection {

    private static Logger logger = Logger.getLogger(RealmKeyProtection.class);

    /** Scope of the options in the keys SPI. No key provider has this ID. */
    public static final String CONFIG_PROVIDER = "secrets-provider";

    private static final String OPTION_PREFIX = "--spi-keys--" + CONFIG_PROVIDER + "--";

    /**
     * Separates realm key ciphertext from other purposes, such as OTP secrets. Not bound to a realm or kid, so realm
     * import with new IDs keeps working.
     */
    private static final byte[] AAD = "keycloak-realm-key:v1".getBytes(StandardCharsets.UTF_8);

    private static volatile RealmKeyProtection instance;

    private final AuthenticatedBaoClient client;
    private final String mount;
    private final String keyName;
    /**
     * Never expires and survives realm cache invalidation, which drops the keys decoded by Keycloak. Decrypted keys
     * are cached only here, never in ComponentModel notes.
     */
    private final Map<String, Entry> cache = new ConcurrentHashMap<>();

    RealmKeyProtection(AuthenticatedBaoClient client, String mount, String keyName) {
        this.client = client;
        this.mount = mount;
        this.keyName = keyName;
    }

    /** Created on first use because the postInit order of the factories is not guaranteed. */
    public static RealmKeyProtection get() {
        RealmKeyProtection result = instance;
        if (result == null) {
            synchronized (RealmKeyProtection.class) {
                result = instance;
                if (result == null) {
                    result = fromConfig(Config.scope("keys", CONFIG_PROVIDER));
                    instance = result;
                }
            }
        }
        return result;
    }

    private static RealmKeyProtection fromConfig(Config.Scope scope) {
        AuthenticatedBaoClient client;
        try {
            client = AuthenticatedBaoClient.fromOptions(scope::get);
        } catch (InvalidOptionException e) {
            throw new IllegalArgumentException(OPTION_PREFIX + e.option() + " " + e.problem(), e);
        }
        String mount = scope.get("transit-mount", "transit");
        String keyName = scope.get("transit-key", "keycloak-realm-keys");
        try {
            BaoPaths.requirePath(mount, "transit-mount");
            BaoPaths.requireSegment(keyName, "transit-key");
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException(OPTION_PREFIX + e.getMessage(), e);
        }
        logger.infof("Realm key protection: %s mount=%s transitKey=%s", client.describe(), mount, keyName);
        return new RealmKeyProtection(client, mount, keyName);
    }

    public String keyName() {
        return keyName;
    }

    public String encrypt(String plaintext) {
        return client.call(c -> c.transitEncrypt(mount, keyName, plaintext.getBytes(StandardCharsets.UTF_8),
                AAD.clone()));
    }

    /**
     * Decrypts with the configured Transit key; the stored key name is only compared.
     *
     * @throws UnusableKeyMaterialException if Transit rejects the ciphertext or the decoder rejects the plaintext.
     */
    <T> T decrypt(String ciphertext, String storedKeyName, String owner, KeyDecoder<T> decoder) {
        Entry entry = cache.get(ciphertext);
        if (entry == null) {
            Entry created = new Entry();
            // Concurrent callers share one Transit call, made without a lock, so a slow OpenBao delays only them.
            entry = cache.putIfAbsent(ciphertext, created);
            if (entry == null) {
                entry = created;
                transitDecrypt(ciphertext, storedKeyName, owner, created);
            }
        }
        String plaintext;
        try {
            plaintext = entry.plaintext.join();
        } catch (CompletionException e) {
            if (e.getCause() instanceof RuntimeException) {
                throw (RuntimeException) e.getCause();
            }
            throw e;
        }
        // Decoded per decoder, so the result is the same on every node whatever decoders were used before.
        return decoder.cast(entry.decoded.computeIfAbsent(decoder, d -> d.decode(plaintext)));
    }

    private void transitDecrypt(String ciphertext, String storedKeyName, String owner, Entry entry) {
        if (!keyName.equals(storedKeyName)) {
            // The stored name is set by admins and imports, so it is not logged.
            logger.warnf("%s records a different Transit key, but is decrypted with the configured key '%s'",
                    owner, keyName);
        }
        try {
            byte[] plaintext = client.call(c -> c.transitDecrypt(mount, keyName, ciphertext, AAD.clone()));
            entry.plaintext.complete(new String(plaintext, StandardCharsets.UTF_8));
        } catch (BaoClient.CiphertextRejectedException e) {
            UnusableKeyMaterialException unusable = new UnusableKeyMaterialException(e.getMessage(), e);
            cache.remove(ciphertext, entry);
            entry.plaintext.completeExceptionally(unusable);
            throw unusable;
        } catch (RuntimeException | Error e) {
            cache.remove(ciphertext, entry);
            entry.plaintext.completeExceptionally(e);
            throw e;
        }
    }

    private static final class Entry {
        final CompletableFuture<String> plaintext = new CompletableFuture<>();
        final Map<KeyDecoder<?>, Object> decoded = new ConcurrentHashMap<>();
    }
}
