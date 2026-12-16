package org.sentinelhitl;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.ArrayList;

public final class AuditLedger {
    private final Path path;
    private String lastHash = "GENESIS";

    public AuditLedger(Path path) throws IOException, AuditTamperException {
        this.path = path;
        if (Files.exists(path) && Files.size(path) > 0) {
            verify();

        }
    }

    public synchronized void append(String actor, String action, String details) throws IOException {
        String timestamp = Instant.now().toString();
        String canonical = sanitize(timestamp) + "|" + sanitize(actor) + "|" + sanitize(action)
                + "|" + sanitize(details) + "|" + lastHash;
        String hash = sha256(canonical);
        Files.createDirectories(path.getParent());
        Files.writeString(path, canonical + "|" + hash + System.lineSeparator(),
                StandardCharsets.UTF_8, StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        lastHash = hash;
    }

    public synchronized void verify() throws IOException, AuditTamperException {
        if (!Files.exists(path)) return;
        String previous = "GENESIS";
        int lineNo = 0;
        for (String line : Files.readAllLines(path, StandardCharsets.UTF_8)) {
            lineNo++;
            if (line.isBlank()) throw new AuditTamperException("Blank audit entry at line " + lineNo);
            String[] parts = line.split("\\|", -1);
            if (parts.length != 6) throw new AuditTamperException("Malformed audit entry at line " + lineNo);
            String canonical = String.join("|", parts[0], parts[1], parts[2], parts[3], parts[4]);
            if (!parts[4].equals(previous) || !sha256(canonical).equals(parts[5]))
                throw new AuditTamperException("Audit chain mismatch at line " + lineNo);
            previous = parts[5];
        }
        lastHash = previous;
    }

    public synchronized List<String> recent(int limit) throws IOException, AuditTamperException {
        if (limit < 0) throw new IllegalArgumentException("Negative limit.");
        verify();
        if (!Files.exists(path)) return List.of();
        List<String> records = new ArrayList<>(Files.readAllLines(path, StandardCharsets.UTF_8));
        return List.copyOf(records.subList(Math.max(0, records.size() - limit), records.size()));
    }


    /** Archive the verified chain; purging removes the archive after starting a new audited chain. */
    public synchronized Path rotate(String actor, boolean purge) throws IOException, AuditTamperException {
        verify();
        String previous = lastHash;
        Path archive = path.resolveSibling("audit-"+java.util.UUID.randomUUID()+".txt");
        boolean moved = Files.exists(path);
        if (moved) Files.move(path,archive);
        lastHash = "GENESIS";
        try {
            append(actor,purge?"AUDIT_PURGE":"AUDIT_ARCHIVE","priorTip="+previous+
                    (purge?"":" archive="+archive.getFileName()));
        } catch(IOException e) {
            Files.deleteIfExists(path);
            if(moved) Files.move(archive,path);
            lastHash=previous;
            throw e;
        }
        if(purge) { Files.deleteIfExists(archive); return null; }
        return moved?archive:null;
    }

    private static String sanitize(String value) { return value == null ? "" : value.replace("|", "/").replace("\\n", " ").replace("\\r", " "); }
    private static String sha256(String value) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) { throw new IllegalStateException(e); }
    }
}
