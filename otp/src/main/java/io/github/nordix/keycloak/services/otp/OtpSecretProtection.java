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

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.jboss.logging.Logger;
import org.keycloak.Config;
import org.keycloak.models.RealmModel;

import io.github.nordix.baoclient.AuthenticatedBaoClient;

/**
 * Encrypts OTP secrets with keys derived from a shared seed that is wrapped by Transit (decision Q14).
 *
 * <ul>
 * <li>Seed: 32 random bytes, wrapped once by Transit encrypt. Each node keeps its current seed in memory
 * (Q15) and makes a new one after {@code seed-max-uses} credentials (Q18). Losing the current seed is
 * harmless: every stored value carries its own wrapped seed.</li>
 * <li>Per credential: key = HKDF-SHA256(seed, random 16-byte salt, info "keycloak-otp:v1") (Q19), then
 * AES-256-GCM with a random 12-byte nonce and associated data "keycloak-otp:v1" (Q16: constant, not bound to
 * realm, user or credential IDs, so realm import with new IDs keeps working).</li>
 * <li>Decrypt: unwrapped seeds are cached by wrapped value (Q17), so one Transit decrypt serves every credential
 * sharing the seed on this node.</li>
 * </ul>
 *
 * Stored value (inside the OTP secretData "value" field), '|' separated:
 * {@code secrets-provider-otp:v1|<transit key>|<wrapped seed>|<salt b64url>|<nonce + ciphertext b64url>}.
 *
 * Options (provider-level form like the vault jar), e.g. {@code --spi-credential--secrets-provider--address}:
 * connection and auth options of {@link AuthenticatedBaoClient} (address, ca-certificate-file, timeouts,
 * auth-method, service-account-file, role, token), transit-mount (default transit), transit-key (template with
 * %realm% / %realm-id%, default keycloak-otp), seed-max-uses (default 1000), seed-cache-size (default 10000).
 *
 * PoC limitations: seed cache entries never expire (refresh policy Q6/Q7/Q17 not implemented).
 */
public final class OtpSecretProtection {

    private static final Logger logger = Logger.getLogger(OtpSecretProtection.class);

    /** Prefix of an encrypted value; anything else is a cleartext secret (stock format). */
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
    private final String keyNameTemplate;
    private final int seedMaxUses;
    private final SecureRandom random = new SecureRandom();

    /** Current seed per Transit key name, used for new encryptions on this node. */
    private final Map<String, CurrentSeed> currentSeeds = new LinkedHashMap<>();

    /** Unwrapped seeds by Transit key + wrapped seed, least recently used evicted first. */
    private final Map<String, byte[]> seedCache;

    /** Transit call counts, read by tests. */
    public final AtomicLong transitEncrypts = new AtomicLong();
    public final AtomicLong transitDecrypts = new AtomicLong();

    OtpSecretProtection(AuthenticatedBaoClient client, String mount, String keyNameTemplate, int seedMaxUses, int seedCacheSize) {
        this.client = client;
        this.mount = mount;
        this.keyNameTemplate = keyNameTemplate;
        this.seedMaxUses = seedMaxUses;
        this.seedCache = Collections.synchronizedMap(new LinkedHashMap<>(16, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<String, byte[]> eldest) {
                return size() > seedCacheSize;
            }
        });
    }

    /** Pseudo provider ID of the option scope: {@code --spi-credential--secrets-provider--<option>}, like the vault jar. */
    public static final String CONFIG_PROVIDER = "secrets-provider";

    /** Instance configured from {@code Config.scope("credential", "secrets-provider")}; created on first use. */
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
        AuthenticatedBaoClient client = AuthenticatedBaoClient.fromOptions(scope::get,
                "--spi-credential--" + CONFIG_PROVIDER + "--");
        String mount = scope.get("transit-mount", "transit");
        String template = scope.get("transit-key", "keycloak-otp");
        int seedMaxUses = scope.getInt("seed-max-uses", 1000);
        int seedCacheSize = scope.getInt("seed-cache-size", 10000);
        logger.infof("OTP secret protection: %s mount=%s transitKey=%s seedMaxUses=%d seedCacheSize=%d",
                client.describe(), mount, template, seedMaxUses, seedCacheSize);
        return new OtpSecretProtection(client, mount, template, seedMaxUses, seedCacheSize);
    }

    public static boolean isEncrypted(String value) {
        return value != null && value.startsWith(PREFIX);
    }

    /** Transit key name for new values of the realm. */
    public String keyNameFor(RealmModel realm) {
        return keyNameTemplate.replace("%realm-id%", realm.getId()).replace("%realm%", realm.getName());
    }

    /** Encrypts a cleartext OTP secret value. Fails if a new seed is needed and Transit fails. */
    public String encrypt(RealmModel realm, String value) {
        String transitKey = keyNameFor(realm);
        CurrentSeed seed = acquireSeed(transitKey);
        byte[] salt = randomBytes(SALT_LENGTH);
        byte[] nonce = randomBytes(NONCE_LENGTH);
        byte[] ciphertext = aesGcm(Cipher.ENCRYPT_MODE, Hkdf.deriveKey(seed.seed, salt, AAD, KEY_LENGTH), nonce,
                value.getBytes(StandardCharsets.UTF_8));
        byte[] nonceAndCiphertext = ByteBuffer.allocate(nonce.length + ciphertext.length)
                .put(nonce).put(ciphertext).array();
        return PREFIX + String.join(SEPARATOR, transitKey, seed.wrapped, B64.encodeToString(salt), B64.encodeToString(nonceAndCiphertext));
    }

    /** Decrypts a value produced by {@link #encrypt}. */
    public String decrypt(String value) {
        if (!isEncrypted(value)) {
            throw new IllegalArgumentException("Not an encrypted OTP secret");
        }
        String[] parts = value.substring(PREFIX.length()).split("\\" + SEPARATOR, -1);
        if (parts.length != 4) {
            throw new IllegalArgumentException("Malformed encrypted OTP secret");
        }
        String transitKey = parts[0];
        String wrapped = parts[1];
        byte[] salt = B64D.decode(parts[2]);
        byte[] nonceAndCiphertext = B64D.decode(parts[3]);
        if (nonceAndCiphertext.length <= NONCE_LENGTH) {
            throw new IllegalArgumentException("Malformed encrypted OTP secret");
        }
        byte[] nonce = Arrays.copyOfRange(nonceAndCiphertext, 0, NONCE_LENGTH);
        byte[] ciphertext = Arrays.copyOfRange(nonceAndCiphertext, NONCE_LENGTH, nonceAndCiphertext.length);
        byte[] key = Hkdf.deriveKey(unwrapSeed(transitKey, wrapped), salt, AAD, KEY_LENGTH);
        return new String(aesGcm(Cipher.DECRYPT_MODE, key, nonce, ciphertext), StandardCharsets.UTF_8);
    }

    /** Current seed of the Transit key; a new one (one Transit encrypt) when absent or used up. */
    private synchronized CurrentSeed acquireSeed(String transitKey) {
        CurrentSeed current = currentSeeds.get(transitKey);
        if (current == null || current.uses >= seedMaxUses) {
            byte[] seed = randomBytes(SEED_LENGTH);
            transitEncrypts.incrementAndGet();
            String wrapped = client.call(c -> c.transitEncrypt(mount, transitKey, seed, AAD));
            seedCache.put(cacheKey(transitKey, wrapped), seed);
            current = new CurrentSeed(seed, wrapped);
            currentSeeds.put(transitKey, current);
            logger.debugf("New OTP seed for Transit key %s", transitKey);
        }
        current.uses++;
        return current;
    }

    /** Seed from the cache, or one Transit decrypt. Not called under a lock, so a slow Transit blocks only this login. */
    private byte[] unwrapSeed(String transitKey, String wrapped) {
        String cacheKey = cacheKey(transitKey, wrapped);
        byte[] seed = seedCache.get(cacheKey);
        if (seed == null) {
            transitDecrypts.incrementAndGet();
            seed = client.call(c -> c.transitDecrypt(mount, transitKey, wrapped, AAD));
            if (seed.length != SEED_LENGTH) {
                throw new IllegalStateException("Unexpected OTP seed length " + seed.length);
            }
            seedCache.put(cacheKey, seed);
        }
        return seed;
    }

    private static String cacheKey(String transitKey, String wrapped) {
        return transitKey + SEPARATOR + wrapped;
    }

    private static byte[] aesGcm(int mode, byte[] key, byte[] nonce, byte[] input) {
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(mode, new SecretKeySpec(key, "AES"), new GCMParameterSpec(TAG_BITS, nonce));
            cipher.updateAAD(AAD);
            return cipher.doFinal(input);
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

    /** Test support: drop unwrapped seeds, so the next decrypt calls Transit. */
    public void clearSeedCache() {
        seedCache.clear();
    }

    /** Test support: start a new seed on the next encrypt. */
    public synchronized void forgetCurrentSeeds() {
        currentSeeds.clear();
    }

    /** Seed used for new encryptions and the number of values encrypted with it on this node. */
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
