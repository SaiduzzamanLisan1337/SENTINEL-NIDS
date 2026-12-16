package org.sentinelhitl;

import java.io.Console;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Scanner;

/** Standard Java console input; :cancel returns to the previous menu. */
public final class ConsoleInput {
    private final Console console;
    private final Scanner scanner;
    private boolean passwordNoticeShown;

    public ConsoleInput() {
        console = System.console();
        scanner = console == null ? new Scanner(System.in, StandardCharsets.UTF_8) : null;
    }

    // Injectable input for repeatable tests.
    ConsoleInput(InputStream source, boolean terminal, boolean installSignalHandler) {
        console = null;
        scanner = new Scanner(source, StandardCharsets.UTF_8);
    }

    public String readLine(String prompt, boolean password) {
        if (password) {
            char[] secret = readPassword(prompt);
            try { return new String(secret); }
            finally { Arrays.fill(secret, '\0'); }
        }
        String value = readPlain(prompt);
        if (value.equalsIgnoreCase(":cancel") || value.equalsIgnoreCase(":back"))
            throw new InputCancelledException();
        return value;
    }

    public char[] readPassword(String prompt) {
        char[] value;
        if (console != null) {
            value = console.readPassword("%s", prompt);
            if (value == null) throw new InputClosedException();
        } else {
            if (!passwordNoticeShown) {
                System.out.println("Note: this console cannot hide password input. Use a real terminal for private entry.");
                passwordNoticeShown = true;
            }
            value = readPlain(prompt).toCharArray();
        }
        if (Arrays.equals(value, ":cancel".toCharArray()) || Arrays.equals(value, ":back".toCharArray())) {
            Arrays.fill(value, '\0');
            throw new InputCancelledException();
        }
        return value;
    }

    private String readPlain(String prompt) {
        String line;
        if (console != null) line = console.readLine("%s", prompt);
        else {
            System.out.print(prompt);
            System.out.flush();
            line = scanner.hasNextLine() ? scanner.nextLine() : null;
        }
        if (line == null) throw new InputClosedException();
        return line.trim();
    }
}
