package org.sentinelhitl;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

/** Imports the eight-column simulated IDS schema in the approved proposal. */
public final class AlertCsvImporter {
    private static final List<String> HEADER = List.of("alert_id", "organization", "source_ip",
            "destination_ip", "attack_type", "score", "severity", "description");

    public record Result(List<NetworkAlert> alerts, int invalidRows, List<String> warnings) {}

    public Result read(Path path) throws IOException {
        try (InputStream input = Files.newInputStream(path)) { return read(input); }
    }

    public Result read(InputStream input) throws IOException {
        if (input == null) throw new IOException("CSV resource missing.");
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(input, StandardCharsets.UTF_8))) {
            String header = reader.readLine();
            if (header == null || !List.of(parseLine(header.replaceFirst("^\uFEFF", ""))).equals(HEADER))
                throw new IOException("Expected CSV header: " + String.join(",", HEADER));
            List<NetworkAlert> alerts = new ArrayList<>();
            List<String> warnings = new ArrayList<>();
            int lineNumber = 1, invalid = 0;
            String line;
            while ((line = reader.readLine()) != null) {
                lineNumber++;
                if (line.isBlank()) continue;
                try {
                    alerts.add(FilePersistenceManager.parseAlertRow(parseLine(line)));
                } catch (IllegalArgumentException | MalformedTelemetryException e) {
                    invalid++;
                    if (warnings.size() < 10) warnings.add("Line " + lineNumber + ": " + e.getMessage());
                }
            }
            return new Result(List.copyOf(alerts), invalid, List.copyOf(warnings));
        } catch (IllegalArgumentException e) {
            throw new IOException("Invalid CSV header: " + e.getMessage(), e);
        }
    }

    /** Handles commas, escaped quotes and malformed quoting; multiline fields are out of scope. */
    static String[] parseLine(String line) {
        List<String> fields = new ArrayList<>();
        StringBuilder field = new StringBuilder();
        boolean quoted = false, closed = false;
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (quoted) {
                if (c == '"' && i + 1 < line.length() && line.charAt(i + 1) == '"') {
                    field.append('"'); i++;
                } else if (c == '"') {
                    quoted = false; closed = true;
                } else field.append(c);
            } else if (c == ',') {
                fields.add(field.toString()); field.setLength(0); closed = false;
            } else if (c == '"' && field.length() == 0 && !closed) {
                quoted = true;
            } else if (c == '"' || closed) {
                throw new IllegalArgumentException("Malformed CSV quoting.");
            } else field.append(c);
        }
        if (quoted) throw new IllegalArgumentException("Unclosed CSV quote.");
        fields.add(field.toString());
        return fields.toArray(String[]::new);
    }
}
