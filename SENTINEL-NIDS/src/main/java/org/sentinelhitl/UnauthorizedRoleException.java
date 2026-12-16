package org.sentinelhitl;

public class UnauthorizedRoleException extends Exception {
    private static final long serialVersionUID = 1L;
    public UnauthorizedRoleException(String message) { super(message); }
}
