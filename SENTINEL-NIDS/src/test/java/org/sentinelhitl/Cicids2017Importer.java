package org.sentinelhitl;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Random;
import java.util.TreeMap;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Streaming adapter for the CICIDS2017 MachineLearningCVE CSV release.
 *
 * It does not use the target Label to calculate the triage score. Labels are retained as
 * administrator-only ground truth so analyst feedback can be evaluated without label leakage.
 */
public final class Cicids2017Importer {
    public static final int DEFAULT_PER_LABEL_LIMIT = 1_000;
    public static final int MAX_PER_LABEL_LIMIT = 5_000;
    private static final long RESERVOIR_SEED = 2017L;

    private Cicids2017Importer() { }

    public static final class ImportResult {
        private final long rowsScanned;
        private final long rowsValid;
        private final long rowsSkipped;
        private final int filesRead;
        private final int perLabelLimit;
        private final List<NetworkAlert> alerts;
        private final Map<String, Long> fullLabelCounts;
        private final Map<String, Integer> selectedLabelCounts;

        private ImportResult(long rowsScanned, long rowsValid, long rowsSkipped, int filesRead,
                             int perLabelLimit, List<NetworkAlert> alerts, Map<String, Long> fullLabelCounts,
                             Map<String, Integer> selectedLabelCounts) {
            this.rowsScanned = rowsScanned;
            this.rowsValid = rowsValid;
            this.rowsSkipped = rowsSkipped;
            this.filesRead = filesRead;
            this.perLabelLimit = perLabelLimit;
            this.alerts = List.copyOf(alerts);
            this.fullLabelCounts = Map.copyOf(fullLabelCounts);
            this.selectedLabelCounts = Map.copyOf(selectedLabelCounts);
        }

        public long rowsScanned() { return rowsScanned; }
        public long rowsValid() { return rowsValid; }
        public long rowsSkipped() { return rowsSkipped; }
        public int filesRead() { return filesRead; }
        public int perLabelLimit() { return perLabelLimit; }
        public List<NetworkAlert> alerts() { return alerts; }
        public Map<String, Long> fullLabelCounts() { return fullLabelCounts; }
        public Map<String, Integer> selectedLabelCounts() { return selectedLabelCounts; }
    }

    private record FlowRecord(String sourceName, long rowNumber, String label, double score,
                              int severity, String description) { }

    private static final class Collector {
        private final int perLabelLimit;
        private final Random random = new Random(RESERVOIR_SEED);
        private final Map<String, Long> seenByLabel = new TreeMap<>();
        private final Map<String, List<FlowRecord>> reservoirByLabel = new TreeMap<>();
        private long rowsScanned;
        private long rowsValid;
        private long rowsSkipped;
        private int filesRead;

        private Collector(int perLabelLimit) {
            validateLimit(perLabelLimit);
            this.perLabelLimit = perLabelLimit;
        }

        private void add(FlowRecord record) {
            rowsValid++;
            long seen = seenByLabel.merge(record.label(), 1L, Long::sum);
            List<FlowRecord> reservoir = reservoirByLabel.computeIfAbsent(record.label(), ignored -> new ArrayList<>());
            if (reservoir.size() < perLabelLimit) {
                reservoir.add(record);
            } else {
                long candidate = nextLongBounded(random, seen);
                if (candidate < perLabelLimit) reservoir.set((int) candidate, record);
            }
        }

        private ImportResult finish() {
            List<FlowRecord> sampled = reservoirByLabel.values().stream().flatMap(List::stream)
                    .sorted(Comparator.comparing(FlowRecord::sourceName).thenComparingLong(FlowRecord::rowNumber))
                    .toList();
            List<NetworkAlert> alerts = new ArrayList<>(sampled.size());
            Map<String, Integer> selectedCounts = new TreeMap<>();
            for (FlowRecord row : sampled) {
                String id = stableId(row.sourceName(), row.rowNumber());
                NetworkAlert alert = new NetworkAlert(id, "CICIDS2017", "N/A", "N/A",
                        "Network Flow", row.score(), row.severity(), row.description(), row.label());
                alerts.add(alert);
                selectedCounts.merge(row.label(), 1, Integer::sum);
            }
            return new ImportResult(rowsScanned, rowsValid, rowsSkipped, filesRead,
                    perLabelLimit, alerts, seenByLabel, selectedCounts);
        }
    }

    public static void validateLimit(int perLabelLimit) {
        if (perLabelLimit < 1 || perLabelLimit > MAX_PER_LABEL_LIMIT) {
            throw new IllegalArgumentException("Per-label sample limit must be between 1 and "
                    + MAX_PER_LABEL_LIMIT + ".");
        }
    }

    public static ImportResult importDataset(Path input, int perLabelLimit) throws IOException {
        validateLimit(perLabelLimit);
        if (input == null || !Files.exists(input)) {
            throw new IOException("Dataset path does not exist: " + input);
        }
        Collector collector = new Collector(perLabelLimit);
        if (Files.isDirectory(input)) {
            List<Path> csvFiles;
            try (var paths = Files.walk(input)) {
                csvFiles = paths.filter(Files::isRegularFile)
                        .filter(p -> p.getFileName().toString().toLowerCase(Locale.ROOT).endsWith(".csv"))
                        .sorted().toList();
            }
            if (csvFiles.isEmpty()) throw new IOException("No CSV files were found in: " + input);
            for (Path csv : csvFiles) {
                try (BufferedReader reader = Files.newBufferedReader(csv, StandardCharsets.UTF_8)) {
                    readSource(reader, csv.getFileName().toString(), collector, false);
                }
            }
        } else if (input.getFileName().toString().toLowerCase(Locale.ROOT).endsWith(".zip")) {
            try (ZipFile zip = new ZipFile(input.toFile())) {
                List<? extends ZipEntry> entries = zip.stream()
                        .filter(e -> !e.isDirectory() && e.getName().toLowerCase(Locale.ROOT).endsWith(".csv"))
                        .sorted(Comparator.comparing(ZipEntry::getName)).toList();
                if (entries.isEmpty()) throw new IOException("The ZIP archive contains no CSV files.");
                for (ZipEntry entry : entries) {
                    try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                            zip.getInputStream(entry), StandardCharsets.UTF_8))) {
                        readSource(reader, Path.of(entry.getName()).getFileName().toString(), collector, false);
                    }
                }
            }
        } else if (Files.isRegularFile(input)) {
            try (BufferedReader reader = Files.newBufferedReader(input, StandardCharsets.UTF_8)) {
                readSource(reader, input.getFileName().toString(), collector, true);
            }
        } else {
            throw new IOException("Dataset path is neither a CSV file, ZIP archive, nor directory.");
        }
        if (collector.filesRead == 0) {
            throw new IOException("No supported CICIDS2017 CSV files were found. Expected the MachineLearningCVE 79-column format with a Label column.");
        }
        if (collector.rowsValid == 0) throw new IOException("CICIDS2017 CSV files were recognized, but no valid flow rows were found.");
        return collector.finish();
    }

    public static ImportResult importResource(InputStream input, String sourceName, int perLabelLimit)
            throws IOException {
        validateLimit(perLabelLimit);
        if (input == null) throw new IOException("Bundled CICIDS2017 sample resource is unavailable.");
        Collector collector = new Collector(perLabelLimit);
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(input, StandardCharsets.UTF_8))) {
            readSource(reader, sourceName == null ? "bundled-cicids2017-sample.csv" : sourceName,
                    collector, true);
        }
        if (collector.rowsValid == 0) throw new IOException("The bundled CICIDS2017 sample contains no valid rows.");
        return collector.finish();
    }

    public static boolean hasCicidsHeader(Path csv) {
        if (csv == null || !Files.isRegularFile(csv)) return false;
        try (BufferedReader reader = Files.newBufferedReader(csv, StandardCharsets.UTF_8)) {
            String line = reader.readLine();
            if (line == null) return false;
            String[] header = FilePersistenceManager.parseCsv(line);
            return Header.from(header) != null;
        } catch (Exception ignored) {
            return false;
        }
    }

    private static void readSource(BufferedReader reader, String sourceName, Collector collector,
                                   boolean failIfUnsupported) throws IOException {
        String headerLine = reader.readLine();
        if (headerLine == null) return;
        Header header = Header.from(FilePersistenceManager.parseCsv(headerLine));
        if (header == null) {
            if (failIfUnsupported) {
                throw new IOException("Not a supported CICIDS2017 MachineLearningCVE CSV: " + sourceName
                        + ". The file must contain the required flow feature columns and Label.");
            }
            return;
        }
        collector.filesRead++;
        String line;
        long rowNumber = 1;
        while ((line = reader.readLine()) != null) {
            rowNumber++;
            if (line.isBlank()) continue;
            collector.rowsScanned++;
            String[] fields = FilePersistenceManager.parseCsv(line);
            if (fields.length != header.columnCount) {
                collector.rowsSkipped++;
                continue;
            }
            String label = canonicalLabel(fields[header.label].trim());
            if (label.isBlank()) {
                collector.rowsSkipped++;
                continue;
            }
            double duration = nonNegative(number(fields[header.flowDuration]));
            double forwardPackets = nonNegative(number(fields[header.forwardPackets]));
            double backwardPackets = nonNegative(number(fields[header.backwardPackets]));
            double packetsPerSecond = nonNegative(number(fields[header.packetsPerSecond]));
            double bytesPerSecond = nonNegative(number(fields[header.bytesPerSecond]));
            double syn = nonNegative(number(fields[header.synFlag]));
            double rst = nonNegative(number(fields[header.rstFlag]));
            double fin = nonNegative(number(fields[header.finFlag]));
            double ack = nonNegative(number(fields[header.ackFlag]));
            double destinationPort = nonNegative(number(fields[header.destinationPort]));

            double score = calculateFeatureOnlyScore(duration, forwardPackets, backwardPackets,
                    packetsPerSecond, bytesPerSecond, syn, rst);
            int severity = Math.max(1, Math.min(10, (int) Math.ceil(score * 10.0)));
            String description = String.format(Locale.ROOT,
                    "CICIDS2017 flow features | file=%s | row=%d | destinationPort=%.0f | flowDurationUs=%.0f"
                            + " | fwdPackets=%.0f | bwdPackets=%.0f | flowPacketsPerSec=%.4f"
                            + " | flowBytesPerSec=%.4f | synFlags=%.0f | rstFlags=%.0f | finFlags=%.0f | ackFlags=%.0f"
                            + " | scoreMethod=feature-only-heuristic",
                    sourceName, rowNumber, destinationPort, duration, forwardPackets, backwardPackets,
                    packetsPerSecond, bytesPerSecond, syn, rst, fin, ack);
            collector.add(new FlowRecord(sourceName, rowNumber, label, score, severity, description));
        }
    }

    private record Header(int columnCount, int destinationPort, int flowDuration, int forwardPackets,
                          int backwardPackets, int bytesPerSecond, int packetsPerSecond,
                          int finFlag, int synFlag, int rstFlag, int ackFlag, int label) {
        private static Header from(String[] columns) {
            Map<String, Integer> indexes = new LinkedHashMap<>();
            for (int i = 0; i < columns.length; i++) {
                String name = columns[i].replace("\uFEFF", "").trim().toLowerCase(Locale.ROOT);
                indexes.put(name, i);
            }
            try {
                return new Header(columns.length,
                        required(indexes, "destination port"),
                        required(indexes, "flow duration"),
                        required(indexes, "total fwd packets"),
                        required(indexes, "total backward packets"),
                        required(indexes, "flow bytes/s"),
                        required(indexes, "flow packets/s"),
                        required(indexes, "fin flag count"),
                        required(indexes, "syn flag count"),
                        required(indexes, "rst flag count"),
                        required(indexes, "ack flag count"),
                        required(indexes, "label"));
            } catch (IllegalArgumentException e) {
                return null;
            }
        }

        private static int required(Map<String, Integer> indexes, String name) {
            Integer index = indexes.get(name);
            if (index == null) throw new IllegalArgumentException("Missing column " + name);
            return index;
        }
    }

    /** Label-blind flow heuristic. The CICIDS ground-truth label is deliberately not an input. */
    private static double calculateFeatureOnlyScore(double durationUs, double fwdPackets,
                                                    double bwdPackets, double packetsPerSecond,
                                                    double bytesPerSecond, double syn, double rst) {
        double totalPackets = Math.max(1.0, fwdPackets + bwdPackets);
        double packetRate = logNormalize(packetsPerSecond, 50_000.0);
        double byteRate = logNormalize(bytesPerSecond, 100_000_000.0);
        double synRatio = clamp01(syn / totalPackets);
        double rstRatio = clamp01(rst / totalPackets);
        double packetImbalance = clamp01(Math.abs(fwdPackets - bwdPackets) / totalPackets);
        double shortFlow = durationUs < 10_000.0 ? 1.0 : durationUs < 100_000.0 ? 0.5 : 0.0;
        double score = 0.28 * packetRate + 0.25 * byteRate + 0.18 * synRatio
                + 0.14 * rstRatio + 0.10 * packetImbalance + 0.05 * shortFlow;
        return Math.round(clamp01(score) * 10_000.0) / 10_000.0;
    }

    private static double logNormalize(double value, double scale) {
        if (Double.isNaN(value) || value <= 0) return 0;
        if (Double.isInfinite(value)) return 1;
        return clamp01(Math.log1p(value) / Math.log1p(scale));
    }

    private static double number(String value) {
        try { return Double.parseDouble(value.trim()); }
        catch (RuntimeException ignored) { return 0; }
    }

    private static double nonNegative(double value) {
        if (Double.isNaN(value) || value < 0 || value == Double.NEGATIVE_INFINITY) return 0;
        return value;
    }

    private static double clamp01(double value) {
        if (!Double.isFinite(value)) return value > 0 ? 1 : 0;
        return Math.max(0, Math.min(1, value));
    }

    private static String canonicalLabel(String raw) {
        if (raw == null) return "";
        String label = raw.replace('\uFEFF', ' ').replace('\uFFFD', '-')
                .replaceAll("\\s+", " ").trim();
        String lower = label.toLowerCase(Locale.ROOT);
        if (lower.isEmpty()) return "";
        if (lower.equals("benign")) return "BENIGN";
        if (lower.contains("web attack") && lower.contains("brute")) return "Web Attack - Brute Force";
        if (lower.contains("web attack") && lower.contains("xss")) return "Web Attack - XSS";
        if (lower.contains("web attack") && lower.contains("sql")) return "Web Attack - SQL Injection";
        if (lower.equals("ddos")) return "DDoS";
        if (lower.equals("bot")) return "Bot";
        if (lower.equals("portscan")) return "PortScan";
        if (lower.equals("infiltration")) return "Infiltration";
        if (lower.equals("heartbleed")) return "Heartbleed";
        if (lower.equals("ftp-patator")) return "FTP-Patator";
        if (lower.equals("ssh-patator")) return "SSH-Patator";
        if (lower.equals("dos hulk")) return "DoS Hulk";
        if (lower.equals("dos goldeneye")) return "DoS GoldenEye";
        if (lower.equals("dos slowhttptest")) return "DoS Slowhttptest";
        if (lower.equals("dos slowloris")) return "DoS slowloris";
        return label;
    }

    private static String stableId(String sourceName, long rowNumber) {
        int hash = sourceName.toLowerCase(Locale.ROOT).hashCode();
        return String.format(Locale.ROOT, "CICIDS-%08X-%08d", hash, rowNumber);
    }

    private static long nextLongBounded(Random random, long bound) {
        if (bound <= 0) throw new IllegalArgumentException("Bound must be positive.");
        long bits, value;
        do {
            bits = random.nextLong() >>> 1;
            value = bits % bound;
        } while (bits - value + (bound - 1) < 0L);
        return value;
    }
}
