package org.sentinelhitl;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.regex.Pattern;
import java.util.zip.*;

/** Streams CIC-IDS-2017 CSV, directory or ZIP input without extracting archives to disk. */
public final class DatasetCsvParser {
    private static final Pattern IPV4 = Pattern.compile("(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)(?:\\.(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)){3}");
    private static final Pattern PORT = Pattern.compile("\\d{1,5}");
    public record Summary(long valid, long invalid, int files, int unsupportedFiles, long withSourceIp) { }
    @FunctionalInterface public interface Visitor { void accept(NetworkFlowRecord flow) throws IOException; }
    private static final class Counts { long valid, invalid, withSourceIp; int files, unsupported; }

    public Summary read(Path input, Visitor visitor) throws IOException {
        Counts c = new Counts();
        if (Files.isDirectory(input)) {
            try (var paths = Files.walk(input)) {
                for (Path p : paths.filter(Files::isRegularFile).filter(DatasetCsvParser::csv).sorted().toList())
                    try (var r = Files.newBufferedReader(p, StandardCharsets.UTF_8)) {
                        readFile(r, input.relativize(p).toString(), visitor, c);
                    }
            }
        } else if (input.toString().toLowerCase(Locale.ROOT).endsWith(".zip")) {
            try (ZipFile zip = new ZipFile(input.toFile())) {
                var entries = zip.stream().filter(e -> !e.isDirectory() &&
                        e.getName().toLowerCase(Locale.ROOT).endsWith(".csv"))
                        .sorted(Comparator.comparing(ZipEntry::getName)).toList();
                for (ZipEntry e : entries)
                    try (var r = new BufferedReader(new InputStreamReader(zip.getInputStream(e), StandardCharsets.UTF_8))) {
                        readFile(r, e.getName(), visitor, c);
                    }
            }
        } else if (Files.isRegularFile(input) && csv(input)) {
            try (var r = Files.newBufferedReader(input, StandardCharsets.UTF_8)) {
                readFile(r, input.getFileName().toString(), visitor, c);
            }
        } else throw new IOException("Choose an existing CSV, ZIP, or directory.");
        return finish(c);
    }

    public Summary readSample(Visitor visitor) throws IOException {
        Counts c = new Counts();
        try (InputStream stream = DatasetCsvParser.class.getResourceAsStream("/sample_data/cicids2017_sample.csv")) {
            if (stream == null) throw new IOException("Sample resource missing.");
            try (var r = new BufferedReader(new InputStreamReader(stream, StandardCharsets.UTF_8))) {
                readFile(r, "cicids2017_sample.csv", visitor, c);
            }
        }
        return finish(c);
    }

    private static boolean csv(Path p) { return p.toString().toLowerCase(Locale.ROOT).endsWith(".csv"); }
    private static Summary finish(Counts c) throws IOException {
        if (c.files == 0) throw new IOException("No supported CIC-IDS-2017 CSV headers found.");
        return new Summary(c.valid, c.invalid, c.files, c.unsupported, c.withSourceIp);
    }

    private void readFile(BufferedReader r, String name, Visitor visitor, Counts counts) throws IOException {
        String first = r.readLine();
        if (first == null) { counts.unsupported++; return; }
        String[] header;
        try { header = split(first); } catch (MalformedFlowDataException e) { counts.unsupported++; return; }
        Map<String,Integer> indexes = new HashMap<>();
        for (int i=0;i<header.length;i++)
            indexes.putIfAbsent(header[i].replace("\uFEFF","").trim().toLowerCase(Locale.ROOT),i);
        if (!indexes.keySet().containsAll(List.of("flow duration","flow packets/s","flow bytes/s","label"))) {
            counts.unsupported++; return;
        }
        counts.files++;
        String line; long row = 1;
        while ((line = r.readLine()) != null) {
            row++;
            if (line.isBlank()) continue;
            NetworkFlowRecord flow;
            try {
                String[] f = split(line);
                if (f.length != header.length) throw new MalformedFlowDataException("Column count mismatch");
                Long duration = Long.valueOf(value(f,indexes,"flow duration"));
                Double packets = Double.valueOf(value(f,indexes,"flow packets/s"));
                Double bytes = Double.valueOf(value(f,indexes,"flow bytes/s"));
                String label = value(f,indexes,"label");
                if (duration < 0 || !Double.isFinite(packets) || packets < 0 ||
                        !Double.isFinite(bytes) || bytes < 0 || label.isBlank())
                    throw new MalformedFlowDataException("Invalid flow metrics or label");
                String sip = ip(value(f,indexes,"source ip")), dip = ip(value(f,indexes,"destination ip"));
                Integer sp = port(value(f,indexes,"source port")), dp = port(value(f,indexes,"destination port"));
                String protocol = value(f,indexes,"protocol");
                if (protocol.isBlank()) protocol = "N/A";
                else if (!protocol.matches("[A-Za-z0-9_-]{1,12}"))
                    throw new MalformedFlowDataException("Invalid protocol");
                flow = new NetworkFlowRecord(name,row,sip,dip,sp,dp,protocol,duration,packets,bytes,label);
            } catch (MalformedFlowDataException | IllegalArgumentException e) {
                counts.invalid++; continue;
            }
            counts.valid++;
            if (!flow.sourceIp().equals("N/A")) counts.withSourceIp++;
            visitor.accept(flow);
        }
    }

    private static String value(String[] f, Map<String,Integer> indexes, String key) {
        Integer i = indexes.get(key); return i == null ? "" : f[i].trim();
    }
    private static String ip(String v) throws MalformedFlowDataException {
        if (v.isBlank() || v.equalsIgnoreCase("N/A")) return "N/A";
        if (!IPV4.matcher(v).matches()) throw new MalformedFlowDataException("Invalid IPv4");
        return v;
    }
    private static Integer port(String v) throws MalformedFlowDataException {
        if (v.isBlank() || v.equalsIgnoreCase("N/A")) return null;
        if (!PORT.matcher(v).matches()) throw new MalformedFlowDataException("Invalid port");
        Integer p = Integer.valueOf(v);
        if (p > 65535) throw new MalformedFlowDataException("Port out of range");
        return p;
    }
    /** Handles escaped double quotes and rejects unmatched quotes; CIC flow records are single-line. */
    static String[] split(String line) throws MalformedFlowDataException {
        ArrayList<String> result = new ArrayList<>();
        StringBuilder field = new StringBuilder();
        boolean quoted = false, ended = false;
        for (int i=0;i<line.length();i++) {
            char ch=line.charAt(i);
            if (quoted) {
                if (ch=='"' && i+1<line.length() && line.charAt(i+1)=='"') { field.append('"'); i++; }
                else if (ch=='"') { quoted=false; ended=true; }
                else field.append(ch);
            } else if (ch==',') { result.add(field.toString()); field.setLength(0); ended=false; }
            else if (ch=='"' && field.toString().isBlank() && !ended) { field.setLength(0); quoted=true; }
            else if (ch=='"' || (ended && !Character.isWhitespace(ch)))
                throw new MalformedFlowDataException("Unexpected quote or trailing character");
            else if (!ended) field.append(ch);
        }
        if (quoted) throw new MalformedFlowDataException("Unclosed quoted field");
        result.add(field.toString());
        return result.toArray(String[]::new);
    }
}
