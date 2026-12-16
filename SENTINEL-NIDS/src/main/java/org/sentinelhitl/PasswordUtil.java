package org.sentinelhitl;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.Locale;

public final class PasswordUtil {
    private static final int ITERATIONS = 210_000;
    private static final int KEY_BITS = 256;
    private static final SecureRandom RANDOM = new SecureRandom();

    private PasswordUtil() {}

    /** Creates a 128-bit, human-copyable recovery code. It is a bearer secret: show it once and store only its hash. */
    public static String newRecoveryCode() {
        byte[] bytes = new byte[16];
        RANDOM.nextBytes(bytes);
        String raw = HexFormat.of().withUpperCase().formatHex(bytes);
        StringBuilder grouped = new StringBuilder();
        for (int i = 0; i < raw.length(); i += 4) {
            if (i > 0) grouped.append('-');
            grouped.append(raw, i, i + 4);
        }
        java.util.Arrays.fill(bytes, (byte) 0);
        return grouped.toString();
    }

    public static char[] normalizeRecoveryCode(String recoveryCode) {
        if (recoveryCode == null) return new char[0];
        String normalized = recoveryCode.replace("-", "").replace(" ", "")
                .trim().toUpperCase(Locale.ROOT);
        if (!normalized.matches("[0-9A-F]{32}")) return new char[0];
        return normalized.toCharArray();
    }

    public static String newSaltHex() {
        byte[] salt = new byte[16];
        RANDOM.nextBytes(salt);
        return HexFormat.of().formatHex(salt);
    }

    public static String deriveHashHex(char[] password, String saltHex) {
        PBEKeySpec spec = new PBEKeySpec(password, HexFormat.of().parseHex(saltHex), ITERATIONS, KEY_BITS);
        try {
            byte[] derived = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                    .generateSecret(spec).getEncoded();
            return HexFormat.of().formatHex(derived);
        } catch (Exception e) {
            throw new IllegalStateException("Password derivation is unavailable.", e);
        } finally {
            spec.clearPassword();
        }
    }

    public static boolean verify(char[] password, String saltHex, String expectedHashHex) {
        byte[] actual = HexFormat.of().parseHex(deriveHashHex(password, saltHex));
        byte[] expected = HexFormat.of().parseHex(expectedHashHex);
        return MessageDigest.isEqual(actual, expected);
    }
}
