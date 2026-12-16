package org.sentinelhitl;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.time.Instant;
import java.util.*;

/** Offline inference service. Never trains, reads labels, or computes baselines from runtime logs. */
public final class NidsService {
    public static final int MAX_HITL=1000;
    private final Path history;
    public NidsService(Path data) throws IOException {history=data.resolve("nids_scans");Files.createDirectories(history);}
    public record Scan(String id,long valid,long invalid,long flagged,Path directory,List<NetworkAlert> queued) { }
    @FunctionalInterface private interface Source {FlowParser.Counts read(FlowParser.Visitor visitor) throws IOException;}
    public Scan scan(Path path,GenericLogParser parser,AnomalyClassifier model,String actor) throws IOException {
        return run(v->parser.read(path,v),model,actor);
    }
    public Scan manual(NetworkFlow flow,AnomalyClassifier model,String actor) throws IOException {
        return run(v->{v.accept(new FlowParser.Row(flow,null,1,"manual"));return new FlowParser.Counts(1,0,1);},model,actor);
    }
    private Scan run(Source source,AnomalyClassifier model,String actor) throws IOException {
        String id=Instant.now().toString().replace(':','-')+"-"+UUID.randomUUID();
        Path staging=Files.createTempDirectory(history,".scan-");Path destination=history.resolve(id);
        ArrayList<NetworkAlert> queued=new ArrayList<>();HashSet<String> unique=new HashSet<>();
        long[] flagged={0}; boolean[] capped={false};
        try {
            FlowParser.Counts counts;
            try(var writer=Files.newBufferedWriter(staging.resolve("incidents.csv"),StandardCharsets.UTF_8)) {
                writer.write("incident_id,source,row,source_ip,destination_ip,source_port,destination_port,protocol,duration_us,packets_per_second,bytes_per_second,score,threshold,model_id,prediction\n");
                counts=source.read(row->{
                    if(row.attack()!=null)throw new IOException("Labeled training record cannot enter runtime inference");
                    NetworkFlow f=row.flow(); double score=model.score(f);
                    if(score<model.threshold())return;
                    flagged[0]++;
                    if(!f.sourceIp().equals("N/A")) {
                        if(unique.size()<100000)unique.add(f.sourceIp());else if(!unique.contains(f.sourceIp()))capped[0]=true;
                    }
                    String incident="NIDS-"+id+"-"+row.row();
                    writer.write(csv(incident,row.source(),row.row(),f.sourceIp(),f.destinationIp(),f.sourcePort(),f.destinationPort(),f.protocol(),
                            f.durationMicros(),f.packetsPerSecond(),f.bytesPerSecond(),score,model.threshold(),model.id(),"SUSPICIOUS"));writer.newLine();
                    if(queued.size()<MAX_HITL)queued.add(new NetworkAlert(incident,"LOCAL",f.sourceIp(),f.destinationIp(),
                            "SUSPICIOUS_FLOW",score,5,"Gaussian NB model="+model.id()+"; threshold="+model.threshold()+"; protocol="+f.protocol()
                            +"; duration_us="+f.durationMicros()+"; packets/s="+f.packetsPerSecond()+"; bytes/s="+f.bytesPerSecond()+"; impact not assessed"));
                });
            }
            if(counts.valid()==0)throw new IOException("No valid flows; no report saved (invalid="+counts.invalid()+")");
            Files.write(staging.resolve("summary.csv"),List.of("metric,value",csv("scan_id",id),csv("actor",actor),csv("model_id",model.id()),
                    csv("threshold",model.threshold()),csv("valid",counts.valid()),csv("invalid",counts.invalid()),csv("suspicious",flagged[0]),
                    csv("likely_benign",counts.valid()-flagged[0]),csv("unique_flagged_source_ips_tracked",unique.size()),csv("source_ip_count_capped",capped[0]),
                    csv("selected_for_hitl",queued.size())),StandardCharsets.UTF_8);
            try{Files.move(staging,destination,StandardCopyOption.ATOMIC_MOVE);}catch(AtomicMoveNotSupportedException e){Files.move(staging,destination);}
            return new Scan(id,counts.valid(),counts.invalid(),flagged[0],destination,List.copyOf(queued));
        } finally {
            if(Files.exists(staging))try(var paths=Files.walk(staging)){for(Path p:paths.sorted(Comparator.reverseOrder()).toList())Files.deleteIfExists(p);}
        }
    }
    public List<Path> history() throws IOException {
        try(var list=Files.list(history)){return list.filter(p->Files.isDirectory(p)&&!p.getFileName().toString().startsWith(".")&&Files.isRegularFile(p.resolve("summary.csv"))&&Files.isRegularFile(p.resolve("incidents.csv"))).sorted(Comparator.reverseOrder()).toList();}
    }
    public static long filter(Path scan,String ip,String protocol,double minimum,java.util.function.Consumer<String> visitor) throws IOException {
        if(!Double.isFinite(minimum)||minimum<0||minimum>1)throw new IllegalArgumentException("Score must be 0-1");
        long matched=0;
        try(var reader=Files.newBufferedReader(scan.resolve("incidents.csv"),StandardCharsets.UTF_8)) {
            reader.readLine();String line;
            while((line=reader.readLine())!=null){String[] f=FlowCsv.split(line);
                if(f.length!=15)throw new IOException("Invalid incident history row");
                if((ip.isBlank()||ip.equals(f[3])||ip.equals(f[4]))&&(protocol.isBlank()||protocol.equalsIgnoreCase(f[7]))&&Double.parseDouble(f[11])>=minimum){matched++;visitor.accept(line);}
            }
        }
        return matched;
    }
    private static String csv(Object... values){return Arrays.stream(values).map(v->{
        String s=v==null?"":v.toString().replace('\r',' ').replace('\n',' ');
        if(!s.isEmpty()&&"=+-@".indexOf(s.charAt(0))>=0)s="'"+s;
        return "\""+s.replace("\"","\"\"")+"\"";
    }).reduce((a,b)->a+","+b).orElse("");}
}
