package io.github.nordix.keycloak.services.otp;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.jboss.logging.Logger;
import org.keycloak.Config;

import io.github.nordix.baoclient.AuthenticatedBaoClient;
import io.github.nordix.baoclient.BaoClient;
import io.github.nordix.baoclient.BaoPaths;
import io.github.nordix.baoclient.InvalidOptionException;

/**
 * Encrypts OTP secrets with keys derived from a random 32-byte seed that is wrapped by Transit.
 *
 * Each node keeps a current seed in memory and makes a new one after {@code seed-max-uses}
 * encryptions. Losing the current seed is harmless, because every stored value carries its own wrapped seed.
 * The key of each value is HKDF-SHA256 of the seed with a random 16-byte salt and info "keycloak-otp:v1".
 * The secret is encrypted with AES-256-GCM, a random 12-byte nonce and associated data "keycloak-otp:v1".
 * The associated data is not bound to realm, user or credential IDs, so realm import with new IDs keeps working.
 * Unwrapped seeds are cached without expiry, so one Transit decrypt serves every value that shares the seed.
 *
 * The "value" field of the OTP secretData is stored as
 * {@code secrets-provider-otp:v1|<transit key>|<wrapped seed>|<salt>|<nonce + ciphertext>},
 * where salt and nonce + ciphertext are unpadded base64url. The transit key name is recorded for information only.
 *
 * Options are given as {@code --spi-credential--secrets-provider--<option>}: the connection and authentication
 * options of {@link AuthenticatedBaoClient}, {@code transit-mount} (default transit), {@code transit-key}
 * (default keycloak-otp, created by the operator), {@code seed-max-uses} (default 1000) and
 * {@code seed-cache-size} (default 10000).
 */
public final class OtpSecretProtection {

    private static Logger logger = Logger.getLogger(OtpSecretProtection.class);

    /** Values without this prefix are cleartext secrets in the built-in Keycloak format. */
    public static final String PREFIX = "secrets-provider-otp:v1|";

    private static final String SEPARATOR = "|";
    private static final byte[] AAD = "keycloak-otp:v1".getBytes(StandardCharsets.UTF_8);
    private static final int SEED_LENGTH = 32;
    private static final int SALT_LENGTH = 16;
    private static final int NONCE_LENGTH = 12;
    private static final int KEY_LENGTH = 32;
    private static final int TAG_BITS = 128;

    private static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder B64D = Base64.getUrlDecoder();

    private static volatile OtpSecretProtection instance;

    private final AuthenticatedBaoClient client;
    private final String mount;
    private final String keyName;
    private final int seedMaxUses;
    private final SecureRandom random = new SecureRandom();

    private CurrentSeed currentSeed;

    private final Map<String, byte[]> seedCache;

    /** Read by tests. */
    public final AtomicLong transitEncrypts = new AtomicLong();
    public final AtomicLong transitDecrypts = new AtomicLong();

    OtpSecretProtection(AuthenticatedBaoClient client, String mount, String keyName, int seedMaxUses, int seedCacheSize) {
        this.client = client;
        this.mount = mount;
        this.keyName = keyName;
        this.seedMaxUses = seedMaxUses;
        this.seedCache = Collections.synchronizedMap(new LinkedHashMap<>(16, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<String, byte[]> eldest) {
                return size() > seedCacheSize;
            }
        });
    }

    /** Not a registered provider ID. It only names the option scope, matching the options of the vault provider. */
    public static final String CONFIG_PROVIDER = "secrets-provider";

    public static OtpSecretProtection get() {
        OtpSecretProtection result = instance;
        if (result == null) {
            synchronized (OtpSecretProtection.class) {
                result = instance;
                if (result == null) {
                    result = fromConfig(Config.scope("credential", CONFIG_PROVIDER));
                    instance = result;
                }
            }
        }
        return result;
    }

    private static OtpSecretProtection fromConfig(Config.Scope scope) {
        AuthenticatedBaoClient client;
        try {
            client = AuthenticatedBaoClient.fromOptions(scope::get);
        } catch (InvalidOptionException e) {
            throw new IllegalArgumentException("--spi-credential--" + CONFIG_PROVIDER + "--" + e.option() + " "
                    + e.problem(), e);
        }
        String mount = scope.get("transit-mount", "transit");
        String keyName = scope.get("transit-key", "keycloak-otp");
        try {
            BaoPaths.requirePath(mount, "transit-mount");
            BaoPaths.requireSegment(keyName, "transit-key");
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("--spi-credential--" + CONFIG_PROVIDER + "--" + e.getMessage(), e);
        }
        int seedMaxUses = scope.getInt("seed-max-uses", 1000);
        int seedCacheSize = scope.getInt("seed-cache-size", 10000);
        logger.infof("OTP secret protection: %s mount=%s transitKey=%s seedMaxUses=%d seedCacheSize=%d",
                client.describe(), mount, keyName, seedMaxUses, seedCacheSize);
        return new OtpSecretProtection(client, mount, keyName, seedMaxUses, seedCacheSize);
    }

    public static boolean isEncrypted(String value) {
        return value != null && value.startsWith(PREFIX);
    }

    public String encrypt(String value) {
        CurrentSeed seed = acquireSeed();
        byte[] salt = randomBytes(SALT_LENGTH);
        byte[] nonce = randomBytes(NONCE_LENGTH);
        byte[] ciphertext = aesGcm(Cipher.ENCRYPT_MODE, Hkdf.deriveKey(seed.seed, salt, AAD, KEY_LENGTH), nonce,
                value.getBytes(StandardCharsets.UTF_8));
        byte[] nonceAndCiphertext = ByteBuffer.allocate(nonce.length + ciphertext.length)
                .put(nonce).put(ciphertext).array();
        return PREFIX + String.join(SEPARATOR, keyName, seed.wrapped, B64.encodeToString(salt), B64.encodeToString(nonceAndCiphertext));
    }

    /** @throws UnusableSecretException if the value is malformed or Transit or AES-GCM rejects it. */
    public String decrypt(String value) {
        if (!isEncrypted(value)) {
            throw new IllegalArgumentException("Not an encrypted OTP secret");
        }
        String[] parts = value.substring(PREFIX.length()).split("\\" + SEPARATOR, -1);
        if (parts.length != 4) {
            throw new UnusableSecretException("Malformed encrypted OTP secret", null);
        }
        String storedKeyName = parts[0];
        String wrapped = parts[1];
        byte[] salt;
        byte[] nonceAndCiphertext;
        try {
            salt = B64D.decode(parts[2]);
            nonceAndCiphertext = B64D.decode(parts[3]);
        } catch (IllegalArgumentException e) {
            throw new UnusableSecretException("Malformed encrypted OTP secret", e);
        }
        if (nonceAndCiphertext.length <= NONCE_LENGTH) {
            throw new UnusableSecretException("Malformed encrypted OTP secret", null);
        }
        byte[] nonce = Arrays.copyOfRange(nonceAndCiphertext, 0, NONCE_LENGTH);
        byte[] ciphertext = Arrays.copyOfRange(nonceAndCiphertext, NONCE_LENGTH, nonceAndCiphertext.length);
        byte[] key = Hkdf.deriveKey(unwrapSeed(wrapped, storedKeyName), salt, AAD, KEY_LENGTH);
        return new String(aesGcm(Cipher.DECRYPT_MODE, key, nonce, ciphertext), StandardCharsets.UTF_8);
    }

    /**
     * The Transit call for a new seed runs without holding the lock, so a slow OpenBao does not block encryptions
     * that can still use the current seed. Callers that need a new seed at the same time each wrap their own; the
     * last one becomes the current seed.
     */
    private CurrentSeed acquireSeed() {
        synchronized (this) {
            if (currentSeed != null && currentSeed.uses < seedMaxUses) {
                currentSeed.uses++;
                return currentSeed;
            }
        }
        byte[] seed = randomBytes(SEED_LENGTH);
        transitEncrypts.incrementAndGet();
        String wrapped = client.call(c -> c.transitEncrypt(mount, keyName, seed, AAD));
        seedCache.put(wrapped, seed);
        CurrentSeed fresh = new CurrentSeed(seed, wrapped);
        fresh.uses = 1;
        synchronized (this) {
            currentSeed = fresh;
        }
        logger.debug("New OTP seed");
        return fresh;
    }

    /**
     * Not synchronized, so a slow Transit decrypt blocks only the login that needs it. Decrypts with the configured
     * Transit key; the stored key name is only compared.
     */
    private byte[] unwrapSeed(String wrapped, String storedKeyName) {
        byte[] seed = seedCache.get(wrapped);
        if (seed == null) {
            if (!keyName.equals(storedKeyName)) {
                // The stored name is set by admins and imports, so it is not logged.
                logger.warnf("OTP secret records a different Transit key, but is decrypted with the configured key '%s'",
                        keyName);
            }
            transitDecrypts.incrementAndGet();
            try {
                seed = client.call(c -> c.transitDecrypt(mount, keyName, wrapped, AAD));
            } catch (BaoClient.CiphertextRejectedException e) {
                throw new UnusableSecretException(e.getMessage(), e);
            }
            if (seed.length != SEED_LENGTH) {
                throw new UnusableSecretException("Unexpected OTP seed length " + seed.length, null);
            }
            seedCache.put(wrapped, seed);
        }
        return seed;
    }

    /** In decrypt mode, a failed tag check means the value is unusable; other failures are environment errors. */
    private static byte[] aesGcm(int mode, byte[] key, byte[] nonce, byte[] input) {
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(mode, new SecretKeySpec(key, "AES"), new GCMParameterSpec(TAG_BITS, nonce));
            cipher.updateAAD(AAD);
            return cipher.doFinal(input);
        } catch (AEADBadTagException e) {
            throw new UnusableSecretException("OTP secret decryption failed", e);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("OTP secret " + (mode == Cipher.ENCRYPT_MODE ? "encryption" : "decryption")
                    + " failed", e);
        } finally {
            Arrays.fill(key, (byte) 0);
        }
    }

    private byte[] randomBytes(int length) {
        byte[] bytes = new byte[length];
        random.nextBytes(bytes);
        return bytes;
    }

    /** For tests. */
    public void clearSeedCache() {
        seedCache.clear();
    }

    /** For tests. */
    public synchronized void forgetCurrentSeeds() {
        currentSeed = null;
    }

    /** Transit or AES-GCM rejected an encrypted value. OpenBao outages are reported as other errors. */
    public static final class UnusableSecretException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        UnusableSecretException(String message, Throwable cause) {
            super(message, cause);
        }
    }

    private static final class CurrentSeed {
        final byte[] seed;
        final String wrapped;
        int uses;

        CurrentSeed(byte[] seed, String wrapped) {
            this.seed = seed;
            this.wrapped = wrapped;
        }
    }
}
