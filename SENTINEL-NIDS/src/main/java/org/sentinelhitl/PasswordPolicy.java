package org.sentinelhitl;

import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Password rules enforced when a SENTINEL-HITL account is created.
 * The denylist is intentionally dependency-free; it blocks common weak terms,
 * but it is not a comprehensive dictionary or a substitute for user judgment.
 */
public final class PasswordPolicy {
    public static final int MIN_LENGTH = 12;

    private static final Set<String> BLOCKED_TERMS = Set.of(
            "password", "passw0rd", "p@ssword", "welcome", "administrator", "admin",
            "letmein", "qwerty", "qwertyuiop", "asdf", "zxcv", "secret", "login",
            "changeme", "default", "guest", "root", "user", "test", "support",
            "monkey", "dragon", "football", "baseball", "soccer", "sunshine",
            "princess", "iloveyou", "trustno", "shadow", "master", "whatever",
            "freedom", "computer", "internet", "summer", "winter", "spring",
            "autumn", "monday", "friday", "hello", "family", "friend", "love",
            "coffee", "flower", "star", "hunter", "killer", "mustang", "batman",
            "superman", "jordan", "michael", "ashley", "jennifer", "charlie",
            "donald", "pokemon", "minecraft"
    );

    private static final Set<String> KEYBOARD_SEQUENCES = Set.of(
            "qwerty", "asdf", "zxcv", "qazwsx", "1qaz2wsx", "zaq12wsx"
    );
    private static final Pattern YEAR = Pattern.compile("(?:19|20)\\d{2}");
    private static final Pattern EIGHT_DIGIT_DATE = Pattern.compile("\\d{8,}");

    private PasswordPolicy() {}

    /** Throws IllegalArgumentException with all detected policy violations. */
    public static void validate(char[] password, String username) {
        if (password == null) {
            throw new IllegalArgumentException("Password is required.");
        }

        StringBuilder errors = new StringBuilder();
        int codePoints = Character.codePointCount(password, 0, password.length);
        boolean upper = false;
        boolean lower = false;
        boolean digit = false;
        boolean special = false;
        boolean whitespace = false;
        StringBuilder digitsOnly = new StringBuilder();

        for (int offset = 0; offset < password.length;) {
            int cp = Character.codePointAt(password, offset, password.length);
            offset += Character.charCount(cp);
            upper |= Character.isUpperCase(cp);
            lower |= Character.isLowerCase(cp);
            digit |= Character.isDigit(cp);
            if (Character.isDigit(cp)) digitsOnly.appendCodePoint(cp);
            whitespace |= Character.isWhitespace(cp);
            special |= !Character.isLetterOrDigit(cp) && !Character.isWhitespace(cp);
        }

        add(errors, codePoints < MIN_LENGTH,
                "Password must contain at least " + MIN_LENGTH + " characters.");
        add(errors, !upper, "Include at least one uppercase letter (A-Z).");
        add(errors, !lower, "Include at least one lowercase letter (a-z).");
        add(errors, !digit, "Include at least one number (0-9).");
        add(errors, !special, "Include at least one special symbol (for example !, @, #, or $).");
        add(errors, whitespace, "Spaces and whitespace characters are not allowed.");

        String normalized = normalize(password);
        String normalizedUsername = normalize(username == null ? new char[0] : username.toCharArray());
        if (normalizedUsername.length() >= 3) {
            add(errors, normalized.contains(normalizedUsername),
                    "Do not include your username in the password.");
        }
        if (username != null) {
            boolean containsUsernamePart = false;
            for (String segment : username.toLowerCase(Locale.ROOT).split("[._-]+")) {
                // Also split mixed identifiers such as analyst2026 into word/number parts.
                for (String part : segment.split("(?<=\\D)(?=\\d)|(?<=\\d)(?=\\D)")) {
                    String normalizedPart = normalize(part.toCharArray());
                    if (normalizedPart.length() >= 3 && normalized.contains(normalizedPart)) {
                        containsUsernamePart = true;
                        break;
                    }
                }
                if (containsUsernamePart) break;
            }
            add(errors, containsUsernamePart,
                    "Do not include your username or parts of it in the password.");
        }

        add(errors, containsBlockedTerm(normalized),
                "Avoid common passwords and dictionary terms such as 'password', 'welcome', or 'qwerty'.");
        add(errors, hasKeyboardSequence(normalized),
                "Avoid obvious keyboard patterns and sequential character runs (for example qwerty or 1234).");
        add(errors, hasRepeatedRun(normalized),
                "Avoid repeating the same character four or more times in a row.");
        add(errors, YEAR.matcher(digitsOnly).find() || EIGHT_DIGIT_DATE.matcher(digitsOnly).find(),
                "Do not include an obvious year or date sequence, which may reveal personal information.");

        if (!errors.isEmpty()) {
            throw new IllegalArgumentException("Password does not meet the policy: " + errors);
        }
    }

    private static void add(StringBuilder errors, boolean condition, String message) {
        if (condition) {
            if (!errors.isEmpty()) errors.append(' ');
            errors.append(message);
        }
    }

    /** Lowercases and removes separators while normalizing common leetspeak substitutions. */
    private static String normalize(char[] value) {
        StringBuilder result = new StringBuilder(value.length);
        for (int offset = 0; offset < value.length;) {
            int cp = Character.codePointAt(value, offset, value.length);
            offset += Character.charCount(cp);
            int normalized = switch (Character.toLowerCase(cp)) {
                case '@', '4' -> 'a';
                case '0' -> 'o';
                case '1', '!' -> 'i';
                case '3' -> 'e';
                case '5', '$' -> 's';
                case '7' -> 't';
                default -> Character.toLowerCase(cp);
            };
            if (Character.isLetterOrDigit(normalized)) result.appendCodePoint(normalized);
        }
        return result.toString();
    }

    private static boolean containsBlockedTerm(String normalized) {
        for (String term : BLOCKED_TERMS) {
            String normalizedTerm = normalize(term.toCharArray());
            if (normalized.contains(normalizedTerm)) return true;
        }
        return false;
    }

    private static boolean hasKeyboardSequence(String normalized) {
        for (String sequence : KEYBOARD_SEQUENCES) {
            if (normalized.contains(sequence)) return true;
        }
        for (int i = 0; i <= normalized.length() - 4; i++) {
            int direction = 0;
            boolean sequential = true;
            for (int j = 1; j < 4; j++) {
                int difference = normalized.charAt(i + j) - normalized.charAt(i + j - 1);
                if (Math.abs(difference) != 1) {
                    sequential = false;
                    break;
                }
                if (direction == 0) direction = difference;
                else if (direction != difference) {
                    sequential = false;
                    break;
                }
            }
            if (sequential) return true;
        }
        return false;
    }

    private static boolean hasRepeatedRun(String normalized) {
        int run = 1;
        for (int i = 1; i < normalized.length(); i++) {
            run = normalized.charAt(i) == normalized.charAt(i - 1) ? run + 1 : 1;
            if (run >= 4) return true;
        }
        return false;
    }
}
