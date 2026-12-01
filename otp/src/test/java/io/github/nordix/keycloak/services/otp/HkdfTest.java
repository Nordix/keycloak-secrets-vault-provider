package io.github.nordix.keycloak.services.otp;

import java.util.HexFormat;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

/**
 * RFC 5869 appendix A test vectors for HMAC-SHA256.
 */
public class HkdfTest {

    private static final HexFormat HEX = HexFormat.of();

    @Test
    public void testCase1() {
        byte[] ikm = HEX.parseHex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
        byte[] salt = HEX.parseHex("000102030405060708090a0b0c");
        byte[] info = HEX.parseHex("f0f1f2f3f4f5f6f7f8f9");

        Assertions.assertEquals("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
                HEX.formatHex(Hkdf.extract(salt, ikm)));
        Assertions.assertEquals("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
                HEX.formatHex(Hkdf.deriveKey(ikm, salt, info, 42)));
    }

    @Test
    public void testCase2LongInputs() {
        byte[] ikm = range(0x00, 80);
        byte[] salt = range(0x60, 80);
        byte[] info = range(0xb0, 80);

        Assertions.assertEquals("06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244",
                HEX.formatHex(Hkdf.extract(salt, ikm)));
        Assertions.assertEquals("b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c"
                + "59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71"
                + "cc30c58179ec3e87c14c01d5c1f3434f1d87",
                HEX.formatHex(Hkdf.deriveKey(ikm, salt, info, 82)));
    }

    @Test
    public void testCase3EmptySaltAndInfo() {
        byte[] ikm = HEX.parseHex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");

        Assertions.assertEquals("19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
                HEX.formatHex(Hkdf.extract(new byte[0], ikm)));
        Assertions.assertEquals("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8",
                HEX.formatHex(Hkdf.deriveKey(ikm, new byte[0], new byte[0], 42)));
    }

    @Test
    public void rejectsInvalidLength() {
        Assertions.assertThrows(IllegalArgumentException.class, () -> Hkdf.expand(new byte[32], null, 0));
        Assertions.assertThrows(IllegalArgumentException.class, () -> Hkdf.expand(new byte[32], null, 255 * 32 + 1));
    }

    private static byte[] range(int start, int length) {
        byte[] bytes = new byte[length];
        for (int i = 0; i < length; i++) {
            bytes[i] = (byte) (start + i);
        }
        return bytes;
    }
}
