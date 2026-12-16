package org.sentinelhitl;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.*;

/** Two-pass streaming scan. Only a bounded incident subset is sent to the HITL queue;
 * the complete flagged history is stored in CSV files rather than accumulated in memory. */
public final class FlowAnalysisService {
    static final int MAX_TRACKED_SOURCES = 50_000;
    static final int MAX_HITL_ALERTS = 1_000;
    private final DatasetCsvParser parser = new DatasetCsvParser();
    private final Path history;

    public FlowAnalysisService(Path dataDirectory) throws IOException {
        history = dataDirectory.resolve("traffic_scans");
        Files.createDirectories(history);
    }
    public record ScanResult(String id, DatasetCsvParser.Summary summary, long flagged, long tp,
                             long fp, long fn, long tn, long untrackedSourceRows, Path incidents,
                             Path report, List<NetworkAlert> queued) { }
    public record Filter(String ip, String protocol, String label) {
        public boolean matches(NetworkFlowRecord f) {
            return (ip.isBlank() || ip.equalsIgnoreCase(f.sourceIp()) || ip.equalsIgnoreCase(f.destinationIp()))
                    && (protocol.isBlank() || protocol.equalsIgnoreCase(f.protocol()))
                    && (label.isBlank() || f.datasetLabel().toLowerCase(Locale.ROOT).contains(label.toLowerCase(Locale.ROOT)));
        }
    }
    public DatasetCsvParser.Summary read(Path input, DatasetCsvParser.Visitor visitor) throws IOException {
        return input == null ? parser.readSample(visitor) : parser.read(input, visitor);
    }
    private static final String INCIDENT_HEADER = "file,row,source_ip,destination_ip,source_port,destination_port,protocol,duration_us,packets_per_sec,bytes_per_sec,dataset_label,reasons";
    public ScanResult scan(Path input, DetectionSettings settings, String actor) throws IOException {
        var packets = new StatisticalDetector.Moments();
        var bytes = new StatisticalDetector.Moments();
        Map<String,Set<Integer>> ports = new HashMap<>();
        long[] skippedSources = {0};
        DatasetCsvParser.Summary first = read(input, f -> {
            packets.add(f.packetsPerSecond());
            bytes.add(f.bytesPerSecond());
            if (f.sourceIp().equals("N/A") || f.destinationPort()==null) return;
            Set<Integer> seen = ports.get(f.sourceIp());
            if (seen==null) {
                if (ports.size() >= MAX_TRACKED_SOURCES) { skippedSources[0]++; return; }
                seen = new HashSet<>();
                ports.put(f.sourceIp(),seen);
            }
            if (seen.size() < settings.distinctPorts()) seen.add(f.destinationPort());
        });
        if (first.valid()==0) throw new IOException("No valid flow records; no scan saved.");
        List<DetectionStrategy> detectors = List.of(new ThresholdDetector(settings,ports),
                new StatisticalDetector(packets,bytes,settings.standardDeviations()));
        String id = Instant.now().toString().replace(":","-") + "-" + UUID.randomUUID().toString().substring(0,8);
        Path staging = Files.createTempDirectory(history, ".scan-");
        Path complete = history.resolve(id);
        Map<String,Long> categories = new TreeMap<>(), flaggedCategories = new TreeMap<>();
        long[] counts = new long[5]; // flagged, true positive, false positive, false negative, true negative
        ArrayList<NetworkAlert> selected = new ArrayList<>();
        try {
            DatasetCsvParser.Summary second;
            try (BufferedWriter out = Files.newBufferedWriter(staging.resolve("incidents.csv"), StandardCharsets.UTF_8)) {
                out.write(INCIDENT_HEADER); out.newLine();
                second = read(input, f -> {
                    String reasons = detectors.stream().map(d -> d.detect(f)).filter(s -> !s.isEmpty())
                            .reduce((a,b) -> a+"+"+b).orElse("");
                    boolean flagged = !reasons.isEmpty(), attack = !f.datasetLabel().equalsIgnoreCase("BENIGN");
                    categories.merge(f.datasetLabel(),1L,Long::sum);
                    counts[flagged ? (attack ? 1 : 2) : (attack ? 3 : 4)]++;
                    if (!flagged) return;
                    counts[0]++;
                    flaggedCategories.merge(f.datasetLabel(),1L,Long::sum);
                    out.write(csv(f.sourceFile(),f.row(),f.sourceIp(),f.destinationIp(),f.sourcePort(),f.destinationPort(),
                            f.protocol(),f.durationMicros(),f.packetsPerSecond(),f.bytesPerSecond(),f.datasetLabel(),reasons));
                    out.newLine();
                    if (selected.size()<MAX_HITL_ALERTS) {
                        boolean critical = reasons.contains("PACKET_RATE") && reasons.contains("BYTE_RATE");
                        double score = critical ? .90 : .55;
                        String flowId = "FLOW-" + digest((input==null?"sample":input.toAbsolutePath().normalize())+"|"+
                                f.sourceFile()+"|"+f.row()+"|"+f.sourceIp()+"|"+f.destinationIp()+"|"+
                                f.sourcePort()+"|"+f.destinationPort()+"|"+f.protocol()+"|"+f.durationMicros()+"|"+
                                f.packetsPerSecond()+"|"+f.bytesPerSecond());
                        String description = "Source="+f.sourceFile()+" row="+f.row()+" protocol="+f.protocol()
                                +" destinationPort="+f.destinationPort()+" packets/s="+f.packetsPerSecond()
                                +" bytes/s="+f.bytesPerSecond()+" reasons="+reasons+"; rule score (not probability)";
                        selected.add(new NetworkAlert(flowId,"CICIDS2017",f.sourceIp(),f.destinationIp(),
                                "Rule-flagged flow",score,critical?9:6,description,f.datasetLabel()));
                    }
                });
            }
            if (!first.equals(second)) throw new IOException("Dataset counts changed during scan; retry with unchanged files.");
            try (BufferedWriter report = Files.newBufferedWriter(staging.resolve("summary.csv"), StandardCharsets.UTF_8)) {
                report.write("metric,value\n");
                Map<String,Object> metrics = new LinkedHashMap<>();
                metrics.put("scan_id",id); metrics.put("actor",actor);
                metrics.put("input",input==null?"Bundled CICIDS2017 sample":input.toAbsolutePath().normalize());
                metrics.put("files",second.files()); metrics.put("unsupported_files",second.unsupportedFiles());
                metrics.put("valid",second.valid()); metrics.put("invalid",second.invalid());
                metrics.put("flagged",counts[0]); metrics.put("TP",counts[1]); metrics.put("FP",counts[2]);
                metrics.put("FN",counts[3]); metrics.put("TN",counts[4]);
                metrics.put("recall",ratio(counts[1],counts[1]+counts[3]));
                metrics.put("precision",ratio(counts[1],counts[1]+counts[2]));
                metrics.put("FPR",ratio(counts[2],counts[2]+counts[4]));
                metrics.put("source_ip_available_rows",second.withSourceIp());
                metrics.put("port_rule_untracked_source_rows",skippedSources[0]);
                metrics.put("max_packets_per_second",settings.maxPacketsPerSecond());
                metrics.put("max_bytes_per_second",settings.maxBytesPerSecond());
                metrics.put("distinct_ports",settings.distinctPorts());
                metrics.put("standard_deviations",settings.standardDeviations());
                metrics.put("hitl_selected",selected.size());
                metrics.put("flagged_not_selected_for_hitl",counts[0]-selected.size());
                metrics.put("evaluation_note","Descriptive same-dataset rule comparison; not held-out ML accuracy");
                for (var entry:metrics.entrySet()) { report.write(csv(entry.getKey(),entry.getValue())); report.newLine(); }
                for (var entry:categories.entrySet()) {
                    report.write(csv("label_total:"+entry.getKey(),entry.getValue())); report.newLine();
                    report.write(csv("label_flagged:"+entry.getKey(),flaggedCategories.getOrDefault(entry.getKey(),0L))); report.newLine();
                }
            }
            try { Files.move(staging,complete,StandardCopyOption.ATOMIC_MOVE); }
            catch (AtomicMoveNotSupportedException e) { Files.move(staging,complete); }
            return new ScanResult(id,second,counts[0],counts[1],counts[2],counts[3],counts[4],skippedSources[0],
                    complete.resolve("incidents.csv"),complete.resolve("summary.csv"),List.copyOf(selected));
        } finally {
            if (Files.exists(staging)) {
                try (var files=Files.list(staging)) { for (Path p:files.toList()) Files.deleteIfExists(p); }
                Files.deleteIfExists(staging);
            }
        }
    }
    public List<Path> history() throws IOException {
        try (var files=Files.list(history)) {
            return files.filter(Files::isDirectory).filter(p -> !p.getFileName().toString().startsWith("."))
                    .filter(p -> Files.isRegularFile(p.resolve("summary.csv")) && Files.isRegularFile(p.resolve("incidents.csv")))
                    .sorted(Comparator.reverseOrder()).toList();
        }
    }
    private static String digest(String data) {
        try { return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data.getBytes(StandardCharsets.UTF_8))); }
        catch (java.security.NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
    }
    private static String ratio(long n,long d) { return d==0 ? "N/A" : String.format(Locale.ROOT,"%.6f",(double)n/d); }
    static String csv(Object... values) {
        return Arrays.stream(values).map(v -> {
            String s = v==null ? "N/A" : v.toString().replace("\n"," ").replace("\r"," ");
            return "\"" + s.replace("\"","\"\"") + "\"";
        }).reduce((a,b) -> a+","+b).orElse("");
    }
}
