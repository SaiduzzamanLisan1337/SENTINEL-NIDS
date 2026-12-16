package org.sentinelhitl;

public final class SocAnalyst extends User {
    public SocAnalyst(String id, String username, String salt, String hash) {
        super(id, username, salt, hash, "ANALYST");
    }
    public SocAnalyst(String id, String username, String salt, String hash,
                      String recoverySalt, String recoveryHash) {
        super(id, username, salt, hash, recoverySalt, recoveryHash, "ANALYST");
    }
    @Override public String dashboardTitle() { return "SOC ANALYST"; }
}
