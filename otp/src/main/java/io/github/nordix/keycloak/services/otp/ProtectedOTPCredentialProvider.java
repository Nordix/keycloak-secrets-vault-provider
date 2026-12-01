package io.github.nordix.keycloak.services.otp;

import java.io.IOException;

import org.jboss.logging.Logger;
import org.keycloak.common.util.ObjectUtil;
import org.keycloak.credential.CredentialInput;
import org.keycloak.credential.CredentialModel;
import org.keycloak.credential.OTPCredentialProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.OTPPolicy;
import org.keycloak.models.RealmModel;
import org.keycloak.models.SingleUseObjectProvider;
import org.keycloak.models.UserCredentialModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.credential.OTPCredentialModel;
import org.keycloak.models.credential.dto.OTPCredentialData;
import org.keycloak.models.credential.dto.OTPSecretData;
import org.keycloak.models.utils.HmacOTP;
import org.keycloak.models.utils.TimeBasedOTP;
import org.keycloak.util.JsonSerialization;

/**
 * OTP credential provider returned for "keycloak-otp", storing the secret encrypted by {@link OtpSecretProtection}.
 *
 * Extends the built-in class because Keycloak casts the provider to {@link OTPCredentialProvider}
 * (OTPFormAuthenticator, ValidateOTP, ResetOTP, UpdateTotp).
 *
 * <ul>
 * <li>{@link #createCredential} (enrollment, admin create user, realm import): encrypts a cleartext secret. A value
 * that is already encrypted (import of an export) is stored unchanged.</li>
 * <li>{@link #isValid} (browser and direct grant login, HOTP enrollment check): decrypts in memory only. The HOTP
 * counter update writes the stored (encrypted) value back.</li>
 * <li>Cleartext values written before the provider was installed are still read (dual-read).</li>
 * </ul>
 *
 * The stored secretData stays the stock JSON {"value": ...}, which other code parses without using the secret.
 */
public class ProtectedOTPCredentialProvider extends OTPCredentialProvider {

    private static final Logger logger = Logger.getLogger(ProtectedOTPCredentialProvider.class);

    public ProtectedOTPCredentialProvider(KeycloakSession session) {
        super(session);
    }

    @Override
    public CredentialModel createCredential(RealmModel realm, UserModel user, OTPCredentialModel credentialModel) {
        String value = credentialModel.getOTPSecretData().getValue();
        if (OtpSecretProtection.isEncrypted(value)) {
            logger.debugf("Storing already encrypted OTP secret of user %s unchanged", user.getUsername());
        } else {
            // Replaces the stored form only; the model's parsed OTPSecretData keeps the cleartext for the caller.
            credentialModel.setSecretData(toJson(new OTPSecretData(OtpSecretProtection.get().encrypt(realm, value))));
        }
        return super.createCredential(realm, user, credentialModel);
    }

    /** Same as {@link OTPCredentialProvider#isValid} except that the secret is decrypted first. */
    @Override
    public boolean isValid(RealmModel realm, UserModel user, CredentialInput credentialInput) {
        if (!(credentialInput instanceof UserCredentialModel)) {
            logger.debug("Expected instance of UserCredentialModel for CredentialInput");
            return false;
        }
        String challengeResponse = credentialInput.getChallengeResponse();
        if (challengeResponse == null) {
            return false;
        }
        if (ObjectUtil.isBlank(credentialInput.getCredentialId())) {
            logger.debugf("CredentialId is null when validating credential of user %s", user.getUsername());
            return false;
        }

        CredentialModel credential = user.credentialManager().getStoredCredentialById(credentialInput.getCredentialId());
        OTPCredentialModel otpCredentialModel = OTPCredentialModel.createFromCredentialModel(credential);
        OTPCredentialData credentialData = otpCredentialModel.getOTPCredentialData();
        OTPPolicy policy = realm.getOTPPolicy();
        byte[] secret = decodedSecret(credential, otpCredentialModel);

        if (OTPCredentialModel.HOTP.equals(credentialData.getSubType())) {
            HmacOTP validator = new HmacOTP(credentialData.getDigits(), credentialData.getAlgorithm(),
                    policy.getLookAheadWindow());
            int counter = validator.validateHOTP(challengeResponse, secret, credentialData.getCounter());
            if (counter < 0) {
                return false;
            }
            // otpCredentialModel holds the stored secretData (encrypted), so only the counter changes.
            otpCredentialModel.updateCounter(counter);
            user.credentialManager().updateStoredCredential(otpCredentialModel);
            return true;
        } else if (OTPCredentialModel.TOTP.equals(credentialData.getSubType())) {
            TimeBasedOTP validator = new TimeBasedOTP(credentialData.getAlgorithm(), credentialData.getDigits(),
                    credentialData.getPeriod(), policy.getLookAheadWindow());
            if (validator.validateTOTP(challengeResponse, secret)) {
                if (policy.isCodeReusable()) {
                    return true;
                }
                SingleUseObjectProvider singleUseStore = session.singleUseObjects();
                long validLifespan = (long) credentialData.getPeriod() * (2L * policy.getLookAheadWindow() + 1);
                return singleUseStore.putIfAbsent(credential.getId() + "." + challengeResponse, validLifespan);
            }
        }
        return false;
    }

    /** Secret bytes as the stock code decodes them (UTF-8 or BASE32), after decrypting an encrypted value. */
    private static byte[] decodedSecret(CredentialModel stored, OTPCredentialModel otpCredentialModel) {
        String value = otpCredentialModel.getOTPSecretData().getValue();
        if (!OtpSecretProtection.isEncrypted(value)) {
            return otpCredentialModel.getDecodedSecret(); // cleartext: stock behavior
        }
        CredentialModel decrypted = new CredentialModel();
        decrypted.setCredentialData(stored.getCredentialData());
        decrypted.setSecretData(toJson(new OTPSecretData(OtpSecretProtection.get().decrypt(value))));
        return OTPCredentialModel.createFromCredentialModel(decrypted).getDecodedSecret();
    }

    private static String toJson(OTPSecretData secretData) {
        try {
            return JsonSerialization.writeValueAsString(secretData);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }
}
