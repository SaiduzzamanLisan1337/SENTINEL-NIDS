package org.sentinelhitl;

/** Account details plus a one-time recovery code shown only when the account is created. */
public record AccountCreation(User user, String recoveryCode) { }
