package io.github.nordix.keycloak.services.keys;

/** Transit rejected the ciphertext, or the plaintext is not a key. OpenBao outages are reported as other errors. */
final class UnusableKeyMaterialException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    UnusableKeyMaterialException(String message) {
        super(message);
    }

    UnusableKeyMaterialException(String message, Throwable cause) {
        super(message, cause);
    }
}
