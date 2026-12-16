package org.sentinelhitl;

import java.io.IOException;
import java.io.InputStream;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.time.Instant;
import java.util.*;
import java.util.regex.Pattern;

public final class FilePersistenceManager {
    private static final Pattern ID = Pattern.compile("ALT-\\d{4,}");
    private static final Pattern IPV4 = Pattern.compile("^(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)(?:\\.(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)){3}$");
    private final Path dataDir;
    private final Path usersFile, alertsFile, feedbackFile, adjudicationsFile;

    public FilePersistenceManager(Path dataDir) throws IOException {
        this.dataDir = dataDir;
        Files.createDirectories(dataDir);
        usersFile = dataDir.resolve("users.csv");
        alertsFile = dataDir.resolve("alerts.csv");
        feedbackFile = dataDir.resolve("feedback.csv");
        adjudicationsFile = dataDir.resolve("adjudications.csv");
        initialize(usersFile, "user_id,username,role,salt_hex,password_hash_hex,recovery_salt_hex,recovery_hash_hex");
        initialize(alertsFile, "alert_id,organization,source_ip,destination_ip,attack_type,score,severity,description,risk,status,assigned_analyst,dataset_label");
        initialize(feedbackFile, "feedback_id,alert_id,analyst,verdict,confidence,submitted_at,rationale");
        initialize(adjudicationsFile, "alert_id,administrator,verdict,adjudicated_at,rationale");
    }

    private void initialize(Path p, String header) throws IOException {
        if (!Files.exists(p)) Files.writeString(p, header + System.lineSeparator(), StandardCharsets.UTF_8,
                StandardOpenOption.CREATE_NEW);
    }

    public Map<String, User> loadUsers() throws IOException {
        Map<String, User> users = new LinkedHashMap<>();
        for (String line : Files.readAllLines(usersFile, StandardCharsets.UTF_8).stream().skip(1).toList()) {
            String[] p = parseCsv(line);
            if (p.length != 5 && p.length != 7) continue;
            String recoverySalt = p.length == 7 ? p[5] : "";
            String recoveryHash = p.length == 7 ? p[6] : "";
            User u = "ADMIN".equals(p[2])
                    ? new SocLeadAdmin(p[0], p[1], p[3], p[4], recoverySalt, recoveryHash)
                    : new SocAnalyst(p[0], p[1], p[3], p[4], recoverySalt, recoveryHash);
            users.put(u.getUsername().toLowerCase(Locale.ROOT), u);
        }
        return users;
    }

    public void saveUser(User u) throws IOException {
        append(usersFile, csv(u.getUserId(), u.getUsername(), u.getRole(), u.getSaltHex(),
                u.getPasswordHashHex(), u.getRecoverySaltHex(), u.getRecoveryHashHex()));
    }

    /** Atomically rewrites account verifiers after recovery-code enrollment or password reset. */
    public void saveUsers(Collection<User> users) throws IOException {
        List<String> lines = new ArrayList<>();
        lines.add("user_id,username,role,salt_hex,password_hash_hex,recovery_salt_hex,recovery_hash_hex");
        for (User u : users) lines.add(csv(u.getUserId(), u.getUsername(), u.getRole(), u.getSaltHex(),
                u.getPasswordHashHex(), u.getRecoverySaltHex(), u.getRecoveryHashHex()));
        atomicWrite(usersFile, lines);
    }

    public List<NetworkAlert> loadAlerts() throws IOException {
        List<NetworkAlert> result = new ArrayList<>();
        for (String line : Files.readAllLines(alertsFile, StandardCharsets.UTF_8).stream().skip(1).toList()) {
            String[] p = parseCsv(line);
            if (p.length != 11 && p.length != 12) continue;
            try {
                NetworkAlert a = new NetworkAlert(p[0], p[1], p[2], p[3], p[4],
                        Double.parseDouble(p[5]), Integer.parseInt(p[6]), p[7], p.length == 12 ? p[11] : "");
                if (!p[8].isBlank() && !p[8].equals("UNASSESSED")) a.setRisk(NetworkAlert.Risk.valueOf(p[8]));
                a.setStatus(p[9]); a.setAssignedAnalyst(p[10]);
                result.add(a);
            } catch (RuntimeException ignored) { }
        }
        return result;
    }

    public void saveAlerts(Collection<NetworkAlert> alerts) throws IOException {
        List<String> lines = new ArrayList<>();
        lines.add("alert_id,organization,source_ip,destination_ip,attack_type,score,severity,description,risk,status,assigned_analyst,dataset_label");
        for (NetworkAlert a : alerts) lines.add(csv(a.getId(), a.getOrganization(), a.getSourceIp(),
                a.getDestinationIp(), a.getAttackType(), Double.toString(a.getScore()),
                Integer.toString(a.getSeverity()), a.getDescription(),
                a.getRisk() == null ? "UNASSESSED" : a.getRisk().name(), a.getStatus(), a.getAssignedAnalyst(),
                a.getDatasetLabel()));
        atomicWrite(alertsFile, lines);
    }

    public void appendFeedback(AnalystFeedback f) throws IOException {
        append(feedbackFile, csv(f.feedbackId(), f.alertId(), f.analyst(), f.verdict(),
                Integer.toString(f.confidence()), f.submittedAt().toString(), f.rationale()));
    }

    public List<AnalystFeedback> loadFeedback() throws IOException {
        List<AnalystFeedback> list = new ArrayList<>();
        for (String line : Files.readAllLines(feedbackFile, StandardCharsets.UTF_8).stream().skip(1).toList()) {
            String[] p = parseCsv(line);
            if (p.length == 7) try {
                list.add(new AnalystFeedback(p[0], p[1], p[2], p[3], Integer.parseInt(p[4]),
                        p[6], Instant.parse(p[5])));
            } catch (RuntimeException ignored) { }
        }
        return list;
    }

    public void appendAdjudication(Adjudication a) throws IOException {
        append(adjudicationsFile, csv(a.alertId(), a.administrator(), a.verdict(),
                a.adjudicatedAt().toString(), a.rationale()));
    }

    public List<Adjudication> loadAdjudications() throws IOException {
        List<Adjudication> list = new ArrayList<>();
        for (String line : Files.readAllLines(adjudicationsFile, StandardCharsets.UTF_8).stream().skip(1).toList()) {
            String[] p = parseCsv(line);
            if (p.length == 5) try {
                list.add(new Adjudication(p[0], p[1], p[2], p[4], Instant.parse(p[3])));
            } catch (RuntimeException ignored) { }
        }
        return list;
    }


    public DetectionSettings loadDetectionSettings() throws IOException {
        Path path = dataDir.resolve("detection.properties");
        if (!Files.exists(path)) return DetectionSettings.defaults();
        Properties p = new Properties();
        try (var input = Files.newInputStream(path)) { p.load(input); }
        try {
            return new DetectionSettings(Double.parseDouble(p.getProperty("maxPacketsPerSecond")),
                    Double.parseDouble(p.getProperty("maxBytesPerSecond")),
                    Integer.parseInt(p.getProperty("distinctPorts")),
                    Double.parseDouble(p.getProperty("standardDeviations")));
        } catch (RuntimeException e) { throw new IOException("Invalid saved detection thresholds",e); }
    }

    public void saveDetectionSettings(DetectionSettings s) throws IOException {
        atomicWrite(dataDir.resolve("detection.properties"), List.of(
                "maxPacketsPerSecond="+s.maxPacketsPerSecond(), "maxBytesPerSecond="+s.maxBytesPerSecond(),
                "distinctPorts="+s.distinctPorts(), "standardDeviations="+s.standardDeviations()));
    }

    public Set<String> loadRetiredUsers() throws IOException {
        Path path=dataDir.resolve("retired_users.txt");
        return Files.exists(path)?new HashSet<>(Files.readAllLines(path,StandardCharsets.UTF_8)):new HashSet<>();
    }

    public void saveRetiredUsers(Set<String> usernames) throws IOException {
        atomicWrite(dataDir.resolve("retired_users.txt"),new ArrayList<>(new TreeSet<>(usernames)));
    }

    public void loadPolicy(RiskPolicy policy) throws IOException {
        Path path = dataDir.resolve("risk_policy.properties");
        if (!Files.exists(path)) return;
        Properties properties = new Properties();
        try (var input = Files.newInputStream(path)) { properties.load(input); }
        try {
            policy.configure(Double.parseDouble(properties.getProperty("lowMaximum")),
                    Double.parseDouble(properties.getProperty("highMinimum")),
                    Integer.parseInt(properties.getProperty("criticalSeverity")));
        } catch (RuntimeException ex) {
            throw new IOException("Invalid saved risk policy: " + path, ex);
        }
    }

    public void savePolicy(RiskPolicy policy) throws IOException {
        atomicWrite(dataDir.resolve("risk_policy.properties"), List.of(
                "lowMaximum=" + policy.getLowMaximum(),
                "highMinimum=" + policy.getHighMinimum(),
                "criticalSeverity=" + policy.getCriticalSeverity()));
    }

    private static void atomicWrite(Path path, List<String> lines) throws IOException {
        Path temp = Files.createTempFile(path.toAbsolutePath().getParent(), "sentinel-", ".tmp");
        try {
            Files.write(temp, lines, StandardCharsets.UTF_8);
            try {
                Files.move(temp, path, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(temp, path, StandardCopyOption.REPLACE_EXISTING);
            }
        } finally { Files.deleteIfExists(temp); }
    }

    public static NetworkAlert parseAlertRow(String[] p) throws MalformedTelemetryException {
        if (p.length != 8) throw new MalformedTelemetryException("Expected 8 CSV columns.");
        String id=p[0].trim(), org=p[1].trim(), src=p[2].trim(), dst=p[3].trim(), type=p[4].trim();
        try {
            if (!ID.matcher(id).matches()) throw new IllegalArgumentException();
            if (!IPV4.matcher(src).matches() || !IPV4.matcher(dst).matches()) throw new IllegalArgumentException();
            double score=Double.parseDouble(p[5].trim());
            int severity=Integer.parseInt(p[6].trim());
            if (!Double.isFinite(score) || score < 0 || score > 1 || severity < 1 || severity > 10)
                throw new IllegalArgumentException();
            if (org.isBlank() || type.isBlank()) throw new IllegalArgumentException();
            return new NetworkAlert(id, org, src, dst, type, score, severity, p[7].trim());
        } catch (RuntimeException e) {
            throw new MalformedTelemetryException("Invalid alert row for ID: " + id);
        }
    }

    public static List<String[]> readCsv(Path path) throws IOException {
        try (BufferedReader reader = Files.newBufferedReader(path, StandardCharsets.UTF_8)) {
            return readCsv(reader);
        }
    }

    /** Read a CSV bundled inside the application JAR or available as a classpath resource. */
    public static List<String[]> readCsv(InputStream input) throws IOException {
        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(input, StandardCharsets.UTF_8))) {
            return readCsv(reader);
        }
    }

    private static List<String[]> readCsv(BufferedReader reader) throws IOException {
        List<String[]> rows = new ArrayList<>();
        String line;
        while ((line = reader.readLine()) != null) {
            if (!line.isBlank()) rows.add(parseCsv(line));
        }
        return rows;
    }

    static String[] parseCsv(String line) {
        List<String> fields = new ArrayList<>();
        StringBuilder current = new StringBuilder();
        boolean quoted = false;
        for (int i=0; i<line.length(); i++) {
            char c=line.charAt(i);
            if (c=='"' && quoted && i+1<line.length() && line.charAt(i+1)=='"') { current.append('"'); i++; }
            else if (c=='"') quoted=!quoted;
            else if (c==',' && !quoted) { fields.add(current.toString()); current.setLength(0); }
            else current.append(c);
        }
        fields.add(current.toString());
        return fields.toArray(String[]::new);
    }

    private static String csv(String... values) {
        return Arrays.stream(values).map(v -> {
            String s = v == null ? "" : v;
            return "\"" + s.replace("\"", "\"\"").replace("\\r", " ").replace("\\n", " ") + "\"";
        }).reduce((a,b) -> a + "," + b).orElse("");
    }
    private static void append(Path p, String line) throws IOException {
        Files.writeString(p, line + System.lineSeparator(), StandardCharsets.UTF_8,
                StandardOpenOption.CREATE, StandardOpenOption.APPEND);
    }
}
