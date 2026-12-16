package org.sentinelhitl;

/** Raised when the console input stream is closed (for example, end-of-file). */
public final class InputClosedException extends RuntimeException {
    private static final long serialVersionUID = 1L;

    public InputClosedException() {
        super("Console input is closed.");
    }
}
