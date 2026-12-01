package io.github.nordix.keycloak.services.otp;

import org.keycloak.credential.CredentialModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.credential.OTPCredentialModel;
import org.keycloak.testframework.remote.providers.runonserver.FetchOnServer;
import org.keycloak.testframework.remote.providers.runonserver.RunOnServer;

/**
 * Code run inside Keycloak via RunOnServer. Kept apart from test classes: the server deserializes lambdas by
 * loading their declaring class, and the server classpath has no admin client classes.
 */
public final class OtpServerSide {

    private OtpServerSide() {
    }

    static CredentialModel otpCredential(KeycloakSession session, String realmName, String username) {
        RealmModel realm = session.realms().getRealmByName(realmName);
        UserModel user = session.users().getUserByUsername(realm, username);
        return user.credentialManager().getStoredCredentialsByTypeStream(OTPCredentialModel.TYPE)
                .findFirst().orElseThrow();
    }

    /** Stored secretData JSON of the user's OTP credential. */
    public static FetchOnServer storedSecretData(String realmName, String username) {
        return session -> otpCredential(session, realmName, username).getSecretData();
    }

    /** Stored credentialData JSON of the user's OTP credential. */
    public static FetchOnServer storedCredentialData(String realmName, String username) {
        return session -> otpCredential(session, realmName, username).getCredentialData();
    }

    /** Stores a cleartext TOTP credential directly, bypassing the provider (as before the provider was installed). */
    public static RunOnServer createCleartextTotp(String realmName, String username, String secret) {
        return session -> {
            RealmModel realm = session.realms().getRealmByName(realmName);
            UserModel user = session.users().getUserByUsername(realm, username);
            user.credentialManager().createStoredCredential(OTPCredentialModel.createTOTP(secret, 6, 30, "HmacSHA1"));
        };
    }

    /** New seed on the next encrypt, empty seed cache, zero Transit call counts. */
    public static RunOnServer resetSeeds() {
        return session -> {
            OtpSecretProtection protection = OtpSecretProtection.get();
            protection.forgetCurrentSeeds();
            protection.clearSeedCache();
            protection.transitEncrypts.set(0);
            protection.transitDecrypts.set(0);
        };
    }

    public static RunOnServer clearSeedCache() {
        return session -> OtpSecretProtection.get().clearSeedCache();
    }

    /** "encrypts,decrypts" Transit call counts. */
    public static FetchOnServer transitCalls() {
        return session -> OtpSecretProtection.get().transitEncrypts.get() + ","
                + OtpSecretProtection.get().transitDecrypts.get();
    }
}
