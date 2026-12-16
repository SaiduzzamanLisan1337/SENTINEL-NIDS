package org.sentinelhitl;

public abstract class User {
    private final String userId;
    private final String username;
    private String saltHex;
    private String passwordHashHex;
    private String recoverySaltHex;
    private String recoveryHashHex;
    private final String role;

    protected User(String userId, String username, String saltHex, String passwordHashHex, String role) {
        this(userId, username, saltHex, passwordHashHex, "", "", role);
    }

    protected User(String userId, String username, String saltHex, String passwordHashHex,
                   String recoverySaltHex, String recoveryHashHex, String role) {
        this.userId = userId;
        this.username = username;
        this.saltHex = saltHex;
        this.passwordHashHex = passwordHashHex;
        this.recoverySaltHex = recoverySaltHex == null ? "" : recoverySaltHex;
        this.recoveryHashHex = recoveryHashHex == null ? "" : recoveryHashHex;
        this.role = role;
    }

    public String getUserId() { return userId; }
    public String getUsername() { return username; }
    public String getSaltHex() { return saltHex; }
    public String getPasswordHashHex() { return passwordHashHex; }
    public String getRecoverySaltHex() { return recoverySaltHex; }
    public String getRecoveryHashHex() { return recoveryHashHex; }
    public boolean hasRecoveryCode() {
        return recoverySaltHex != null && !recoverySaltHex.isBlank()
                && recoveryHashHex != null && !recoveryHashHex.isBlank();
    }
    public String getRole() { return role; }

    void updateCredentials(String newSaltHex, String newPasswordHashHex,
                           String newRecoverySaltHex, String newRecoveryHashHex) {
        this.saltHex = newSaltHex;
        this.passwordHashHex = newPasswordHashHex;
        this.recoverySaltHex = newRecoverySaltHex;
        this.recoveryHashHex = newRecoveryHashHex;
    }

    void updateRecoveryCode(String newRecoverySaltHex, String newRecoveryHashHex) {
        this.recoverySaltHex = newRecoverySaltHex;
        this.recoveryHashHex = newRecoveryHashHex;
    }

    public abstract String dashboardTitle();
}
