package org.sentinelhitl;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.zip.*;

/** Training-only adapter. Reads just the three shared behavioural metrics and label. */
public final class CicIdsTrainingParser implements FlowParser {
    private static final Set<String> LABELS = Set.of("BENIGN", "BOT", "DDOS", "DOS GOLDENEYE", "DOS HULK",
            "DOS SLOWHTTPTEST", "DOS SLOWLORIS", "FTP-PATATOR", "SSH-PATATOR", "HEARTBLEED",
            "INFILTRATION", "PORTSCAN");
    private static final class Tally { long valid, invalid; int files; }
    @Override public Counts read(Path path, Visitor visitor) throws IOException {
        Tally t = new Tally();
        if (Files.isDirectory(path)) {
            try (var paths = Files.walk(path)) {
                for (Path p : paths.filter(Files::isRegularFile).filter(x -> x.toString().toLowerCase(Locale.ROOT).endsWith(".csv")).sorted().toList()) {
                    try (var in = Files.newInputStream(p)) { readFile(in, p.getFileName().toString(), visitor, t); }
                }
            }
        } else if (path.toString().toLowerCase(Locale.ROOT).endsWith(".zip")) {
            try (ZipFile zip = new ZipFile(path.toFile())) {
                var entries = zip.stream().filter(e -> !e.isDirectory() && e.getName().toLowerCase(Locale.ROOT).endsWith(".csv"))
                        .sorted(Comparator.comparing(ZipEntry::getName)).toList();
                for (ZipEntry e : entries) try (var in = zip.getInputStream(e)) { readFile(in, e.getName(), visitor, t); }
            }
        } else {
            try (var in = Files.newInputStream(path)) { readFile(in, path.getFileName().toString(), visitor, t); }
        }
        if (t.files == 0 || t.valid == 0) throw new IOException("No valid labeled training flows found");
        return new Counts(t.valid, t.invalid, t.files);
    }
    private static String norm(String s) { return s.replace("\uFEFF", "").trim().toLowerCase(Locale.ROOT); }
    private static void readFile(InputStream stream, String name, Visitor visitor, Tally t) throws IOException {
        try (BufferedReader r = new BufferedReader(new InputStreamReader(stream, StandardCharsets.UTF_8), 65536)) {
            String header = r.readLine();
            if (header == null) throw new IOException("Empty training file: " + name);
            String[] h = header.split(",", -1);
            int d=-1, p=-1, b=-1, l=-1;
            for (int i=0; i<h.length; i++) {
                switch (norm(h[i])) {
                    case "flow duration" -> d=i; case "flow packets/s" -> p=i;
                    case "flow bytes/s" -> b=i; case "label" -> l=i; default -> { }
                }
            }
            if (Math.min(Math.min(d,p), Math.min(b,l)) < 0) throw new IOException("Missing CIC training columns: " + name);
            t.files++;
            String line; long row = 1;
            while ((line=r.readLine()) != null) {
                row++;
                NetworkFlow flow; boolean attack;
                try {
                    // CIC files are single-line CSV. Fast selective extraction avoids allocating 79 fields per flow.
                    String[] values = select(line, h.length, d,p,b,l);
                    long duration = Long.parseLong(values[0].trim());
                    double packets = Double.parseDouble(values[1].trim());
                    double bytes = Double.parseDouble(values[2].trim());
                    String label = values[3].trim().toUpperCase(Locale.ROOT);
                    if (!LABELS.contains(label) && !label.startsWith("WEB ATTACK")) throw new IllegalArgumentException("Unknown training label");
                    attack = !label.equals("BENIGN");
                    flow = new NetworkFlow(null,null,null,null,null,duration,packets,bytes);
                } catch (IllegalArgumentException | InvalidFlowFormatException e) { t.invalid++; continue; }
                t.valid++; visitor.accept(new Row(flow,attack,row,name));
            }
        }
    }
    private static String[] select(String line, int width, int d, int p, int b, int l) throws InvalidFlowFormatException {
        if (line.indexOf('"') >= 0) {
            try {
                String[] f=FlowCsv.split(line);
                if (f.length != width) throw new InvalidFlowFormatException("Wrong training row width");
                return new String[]{f[d],f[p],f[b],f[l]};
            } catch (IOException e) { throw new InvalidFlowFormatException(e.getMessage()); }
        }
        String[] out = new String[4];
        int start=0, col=0;
        while (true) {
            int end=line.indexOf(',',start); if (end<0) end=line.length();
            if(col==d) out[0]=line.substring(start,end);
            if(col==p) out[1]=line.substring(start,end);
            if(col==b) out[2]=line.substring(start,end);
            if(col==l) out[3]=line.substring(start,end);
            col++; if(end==line.length()) break; start=end+1;
        }
        if(col!=width || out[0]==null || out[1]==null || out[2]==null || out[3]==null)
            throw new InvalidFlowFormatException("Wrong training row width");
        return out;
    }
}
