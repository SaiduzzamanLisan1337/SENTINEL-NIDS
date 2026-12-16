package org.sentinelhitl;

/** Raised when the user cancels the current console prompt with Ctrl+C or :cancel. */
public final class InputCancelledException extends RuntimeException {
    private static final long serialVersionUID = 1L;

    public InputCancelledException() {
        super("Input cancelled by user.");
    }
}
