package org.sentinelhitl;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

/** Generic unlabeled CSV or tab-separated TXT adapter. Header mappings are user configurable. */
public final class GenericLogParser implements FlowParser {
    public record Mapping(String duration, String packets, String bytes, String sourceIp, String destinationIp,
                          String sourcePort, String destinationPort, String protocol, double durationToMicros) {
        public Mapping {
            if (!Set.of(1.0,1000.0,1000000.0).contains(durationToMicros))
                throw new IllegalArgumentException("Duration unit must be us, ms or s");
        }
        public static Mapping standard() {
            return new Mapping("duration_us","packets_per_second","bytes_per_second","src_ip","dst_ip","src_port","dst_port","protocol",1);
        }
    }
    private final Mapping mapping;
    public GenericLogParser(Mapping mapping) { this.mapping=mapping; }
    @Override public Counts read(Path path, Visitor visitor) throws IOException {
        long good=0,bad=0,row=1;
        try(var r=Files.newBufferedReader(path,StandardCharsets.UTF_8)) {
            String header=r.readLine(); if(header==null) throw new IOException("Empty traffic log");
            boolean tabs=header.indexOf('\t')>=0;
            Map<String,Integer> indexes=new HashMap<>();
            String[] fields=fields(header,tabs);
            for(int i=0;i<fields.length;i++) {
                String key=normalize(fields[i]);
                if(indexes.putIfAbsent(key,i)!=null) throw new IOException("Duplicate header: "+key);
                if(Set.of("label","attack_label","ground_truth","class_label").contains(key))
                    throw new IOException("Labeled data is training-only; provide an unlabeled flow log");
            }
            int d=required(indexes,mapping.duration()),p=required(indexes,mapping.packets()),b=required(indexes,mapping.bytes());
            String line;
            while((line=r.readLine())!=null) {
                row++;
                NetworkFlow flow;
                try {
                    String[] f=fields(line,tabs);
                    if(f.length!=fields.length) throw new InvalidFlowFormatException("Wrong row width");
                    flow=make(f[d],f[p],f[b],optional(f,indexes,mapping.sourceIp()),optional(f,indexes,mapping.destinationIp()),
                            optional(f,indexes,mapping.sourcePort()),optional(f,indexes,mapping.destinationPort()),optional(f,indexes,mapping.protocol()),mapping.durationToMicros());
                } catch(IllegalArgumentException | InvalidFlowFormatException | IOException e) {bad++;continue;}
                good++; visitor.accept(new Row(flow,null,row,path.getFileName().toString()));
            }
        }
        return new Counts(good,bad,1);
    }
    public static NetworkFlow make(String duration,String packets,String bytes,String src,String dst,String sport,String dport,String protocol,double factor) throws InvalidFlowFormatException {
        try {
            Double converted=Double.valueOf(duration.trim())*factor;
            if(!Double.isFinite(converted)||converted<0||converted>=Long.MAX_VALUE) throw new IllegalArgumentException("Invalid duration");
            Long micros=Math.round(converted);
            return new NetworkFlow(src,dst,NetworkFlow.port(sport),NetworkFlow.port(dport),protocol,micros,
                    Double.valueOf(packets.trim()),Double.valueOf(bytes.trim()));
        } catch(IllegalArgumentException e) {throw new InvalidFlowFormatException(e.getMessage());}
    }
    private static String normalize(String s) {return s.replace("\uFEFF","").trim().toLowerCase(Locale.ROOT);}
    private static int required(Map<String,Integer> m,String key) throws IOException {
        Integer i=m.get(normalize(key)); if(i==null) throw new IOException("Missing required metric column: "+key); return i;
    }
    private static String optional(String[] f,Map<String,Integer> m,String key) {
        Integer i=m.get(normalize(key)); return i==null?"":f[i].trim();
    }
    private static String[] fields(String line,boolean tabs) throws IOException {
        if(tabs) return line.split("\t",-1);
        return FlowCsv.split(line);
    }
}
