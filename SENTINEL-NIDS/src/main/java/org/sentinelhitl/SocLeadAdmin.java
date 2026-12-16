package org.sentinelhitl;

public final class SocLeadAdmin extends User {
    public SocLeadAdmin(String id, String username, String salt, String hash) {
        super(id, username, salt, hash, "ADMIN");
    }
    public SocLeadAdmin(String id, String username, String salt, String hash,
                        String recoverySalt, String recoveryHash) {
        super(id, username, salt, hash, recoverySalt, recoveryHash, "ADMIN");
    }
    @Override public String dashboardTitle() { return "SOC LEAD ADMINISTRATOR"; }
}
