package org.sentinelhitl;

import java.io.IOException;
import java.util.*;

public final class AuthService {
    private final FilePersistenceManager persistence;
    private final Map<String, User> users;
    private final Set<String> retiredUsers;

    public AuthService(FilePersistenceManager persistence) throws IOException {
        this.persistence = persistence;
        this.users = new HashMap<>(persistence.loadUsers());
        this.retiredUsers = persistence.loadRetiredUsers();
    }

    public boolean hasUsers() { return !users.isEmpty(); }
    public Collection<User> allUsers() { return Collections.unmodifiableCollection(users.values()); }

    /** Compatibility API for callers that do not display the recovery code. UI code should use createUserWithRecovery. */
    public User createUser(String username, char[] password, boolean admin) throws IOException {
        return createUserWithRecovery(username, password, admin).user();
    }

    /** Only a logged-in SOC lead may create further accounts. */
    public AccountCreation createAccount(User actor, String username, char[] password, boolean admin)
            throws IOException, UnauthorizedRoleException {
        if (!(actor instanceof SocLeadAdmin) || findUser(actor.getUsername()) != actor) {
            if (password != null) Arrays.fill(password, '\0');
            throw new UnauthorizedRoleException("Only authenticated SOC leads may create accounts.");
        }
        return createUserWithRecovery(username, password, admin);
    }

    /** Validate a new username before asking the user to enter a password. */
    public void validateNewUsername(String username) {
        String trimmedUsername = username == null ? "" : username.trim();
        String normalized = trimmedUsername.toLowerCase(Locale.ROOT);
        if (!normalized.matches("[a-zA-Z0-9._-]{3,24}"))
            throw new IllegalArgumentException("Username must be 3-24 characters: letters, digits, dot, underscore or hyphen.");
        if (users.containsKey(normalized) || retiredUsers.contains(normalized)) throw new IllegalArgumentException("Username already exists.");
    }

    public AccountCreation createUserWithRecovery(String username, char[] password, boolean admin) throws IOException {
        if (password == null) throw new IllegalArgumentException("Password is required.");
        try {
            String trimmedUsername = username == null ? "" : username.trim();
            validateNewUsername(trimmedUsername);
            String normalized = trimmedUsername.toLowerCase(Locale.ROOT);

            PasswordPolicy.validate(password, trimmedUsername);
            ensurePasswordIsUnique(password, null);

            String salt = PasswordUtil.newSaltHex();
            String hash = PasswordUtil.deriveHashHex(password, salt);
            String recoveryCode = PasswordUtil.newRecoveryCode();
            String recoverySalt = PasswordUtil.newSaltHex();
            String recoveryHash = hashRecoveryCode(recoveryCode, recoverySalt);
            String id = "USR-" + UUID.randomUUID().toString().substring(0, 8).toUpperCase(Locale.ROOT);
            User user = admin
                    ? new SocLeadAdmin(id, trimmedUsername, salt, hash, recoverySalt, recoveryHash)
                    : new SocAnalyst(id, trimmedUsername, salt, hash, recoverySalt, recoveryHash);
            Map<String, User> updated = new HashMap<>(users);
            updated.put(normalized, user);
            persistence.saveUsers(updated.values());
            users.put(normalized, user);
            return new AccountCreation(user, recoveryCode);
        } finally {
            Arrays.fill(password, '\0');
        }
    }

    public User login(String username, char[] password) throws AuthenticationException {
        if (password == null) throw new AuthenticationException("Invalid username or password.");
        try {
            User user = username == null ? null : users.get(username.trim().toLowerCase(Locale.ROOT));
            if (user == null || !PasswordUtil.verify(password, user.getSaltHex(), user.getPasswordHashHex()))
                throw new AuthenticationException("Invalid username or password.");
            return user;
        } finally {
            Arrays.fill(password, '\0');
        }
    }

    /**
     * Existing v1.2 accounts predate recovery codes. After their next successful login, issue
     * a code once and persist only its PBKDF2 verifier. Returns null when a code already exists.
     */
    public String ensureRecoveryCode(String username) throws IOException {
        User user = findUser(username);
        if (user == null || user.hasRecoveryCode()) return null;
        String recoveryCode = PasswordUtil.newRecoveryCode();
        String salt = PasswordUtil.newSaltHex();
        user.updateRecoveryCode(salt, hashRecoveryCode(recoveryCode, salt));
        persistence.saveUsers(users.values());
        return recoveryCode;
    }

    /** Rotates an account's recovery code after verifying the current password. */
    public String regenerateRecoveryCode(String username, char[] currentPassword)
            throws AuthenticationException, IOException {
        if (currentPassword == null) throw new AuthenticationException("Invalid username or password.");
        try {
            User user = findUser(username);
            if (user == null || !PasswordUtil.verify(currentPassword,
                    user.getSaltHex(), user.getPasswordHashHex())) {
                throw new AuthenticationException("Invalid username or password.");
            }
            String recoveryCode = PasswordUtil.newRecoveryCode();
            String salt = PasswordUtil.newSaltHex();
            user.updateRecoveryCode(salt, hashRecoveryCode(recoveryCode, salt));
            persistence.saveUsers(users.values());
            return recoveryCode;
        } finally {
            Arrays.fill(currentPassword, '\0');
        }
    }

    /** Check recovery details before displaying the new-password prompts. */
    public boolean isRecoveryCodeValid(String username, String recoveryCode) {
        User user = findUser(username);
        char[] normalizedCode = PasswordUtil.normalizeRecoveryCode(recoveryCode);
        try {
            return user != null && user.hasRecoveryCode() && normalizedCode.length > 0
                    && PasswordUtil.verify(normalizedCode, user.getRecoverySaltHex(), user.getRecoveryHashHex());
        } finally {
            Arrays.fill(normalizedCode, '\0');
        }
    }

    /**
     * Resets a password using the account's one-time recovery code. A successful reset rotates
     * the code, so the old one cannot be reused. No email service is assumed by this offline app.
     */
    public String resetPassword(String username, String recoveryCode, char[] newPassword)
            throws AuthenticationException, IOException {
        if (newPassword == null) throw new IllegalArgumentException("New password is required.");
        char[] normalizedCode = PasswordUtil.normalizeRecoveryCode(recoveryCode);
        try {
            User user = findUser(username);
            if (user == null || !user.hasRecoveryCode() || normalizedCode.length == 0
                    || !PasswordUtil.verify(normalizedCode, user.getRecoverySaltHex(), user.getRecoveryHashHex())) {
                throw new AuthenticationException("Invalid username or recovery code.");
            }

            PasswordPolicy.validate(newPassword, user.getUsername());
            if (PasswordUtil.verify(newPassword, user.getSaltHex(), user.getPasswordHashHex())) {
                throw new IllegalArgumentException("Choose a new password different from your current password.");
            }
            ensurePasswordIsUnique(newPassword, user);

            String newSalt = PasswordUtil.newSaltHex();
            String newHash = PasswordUtil.deriveHashHex(newPassword, newSalt);
            String nextRecoveryCode = PasswordUtil.newRecoveryCode();
            String nextRecoverySalt = PasswordUtil.newSaltHex();
            String nextRecoveryHash = hashRecoveryCode(nextRecoveryCode, nextRecoverySalt);

            user.updateCredentials(newSalt, newHash, nextRecoverySalt, nextRecoveryHash);
            persistence.saveUsers(users.values());
            return nextRecoveryCode;
        } finally {
            Arrays.fill(normalizedCode, '\0');
            Arrays.fill(newPassword, '\0');
        }
    }


    /** Prevent self-deletion and username reuse, preserving historical feedback attribution. */
    public void deleteAccount(User actor, String username) throws IOException, UnauthorizedRoleException {
        if (!(actor instanceof SocLeadAdmin) || findUser(actor.getUsername()) != actor)
            throw new UnauthorizedRoleException("Only an authenticated administrator may delete accounts.");
        User target=findUser(username);
        if(target==null) throw new IllegalArgumentException("Unknown account.");
        if(target==actor) throw new IllegalArgumentException("Cannot delete your active account.");
        String key=target.getUsername().toLowerCase(Locale.ROOT);
        Set<String> retired=new HashSet<>(retiredUsers); retired.add(key);
        Map<String,User> remaining=new HashMap<>(users); remaining.remove(key);
        persistence.saveRetiredUsers(retired);
        retiredUsers.add(key);
        persistence.saveUsers(remaining.values());
        users.remove(key);
    }

    private User findUser(String username) {
        return username == null ? null : users.get(username.trim().toLowerCase(Locale.ROOT));
    }

    private void ensurePasswordIsUnique(char[] password, User except) {
        for (User existing : users.values()) {
            if (existing != except && PasswordUtil.verify(password,
                    existing.getSaltHex(), existing.getPasswordHashHex())) {
                throw new IllegalArgumentException(
                        "Password reuse is not allowed. Every SENTINEL-HITL account must have a different password.");
            }
        }
    }

    private static String hashRecoveryCode(String code, String salt) {
        char[] chars = PasswordUtil.normalizeRecoveryCode(code);
        try {
            return PasswordUtil.deriveHashHex(chars, salt);
        } finally {
            Arrays.fill(chars, '\0');
        }
    }
}
