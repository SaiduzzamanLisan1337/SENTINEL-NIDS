package org.sentinelhitl;

import java.nio.file.*;
import java.util.*;
import java.util.zip.*;
import java.nio.charset.StandardCharsets;

public final class TrafficAnalysisTest {
    private static void check(boolean ok,String msg) { if(!ok) throw new AssertionError(msg); }
    public static void main(String[] args) throws Exception {
        Path temp=Files.createTempDirectory("sentinel-traffic-test");
        try {
            var store=new FilePersistenceManager(temp);
            var settings=new DetectionSettings(100,1000,2,3);
            store.saveDetectionSettings(settings);
            check(new FilePersistenceManager(temp).loadDetectionSettings().equals(settings),"Threshold persistence");
            var service=new FlowAnalysisService(temp);
            Path flow=temp.resolve("flows.csv");
            String header=" Source IP, Destination IP, Source Port, Destination Port, Protocol, Flow Duration, Flow Packets/s,Flow Bytes/s, Label\n";
            String lines="192.0.2.1,192.0.2.2,1234,80,6,1000,5,10,BENIGN\n"
                    +"192.0.2.1,192.0.2.2,1234,81,6,1000,5,10,PortScan\n"
                    +"192.0.2.3,192.0.2.2,1234,80,6,1000,101,1001,DDoS\n"
                    +"192.0.2.4,192.0.2.2,1234,80,6,1000,1,10,BENIGN\n"
                    +"192.0.2.4,192.0.2.2,1234,80,6,1000,1,Infinity,BENIGN\n"
                    +"192.0.2.4,192.0.2.2,1234,80,6,1000,NaN,1,BENIGN\n"
                    +"999.0.0.1,192.0.2.2,1234,80,6,1000,1,1,BENIGN\n"
                    +"192.0.2.4,192.0.2.2,1234,65536,6,1000,1,1,BENIGN\n"
                    +"192.0.2.4,192.0.2.2,1234,80,6,1000,1,1,\"unclosed\n";
            Files.writeString(flow,header+lines,StandardCharsets.UTF_8);
            ArrayList<NetworkFlowRecord> records=new ArrayList<>();
            var parsed=service.read(flow,records::add);
            check(parsed.valid()==4 && parsed.invalid()==5 && parsed.withSourceIp()==4,"CSV validation");
            check(records.stream().filter(new FlowAnalysisService.Filter("192.0.2.1","6","port")::matches).count()==1,"Filter");
            var scan=service.scan(flow,settings,"tester");
            check(scan.flagged()==3 && scan.tp()==2 && scan.fp()==1 && scan.fn()==0 && scan.tn()==1,"Rule/port scan counts");
            check(scan.queued().size()==3 && Files.readAllLines(scan.incidents()).size()==4,"Incident history");
            check(new FlowAnalysisService(temp).history().size()==1,"History persisted");
            var changed= new ThresholdDetector(settings,Map.of());
            var f=records.get(2);
            var different=new NetworkFlowRecord(f.sourceFile(),f.row(),f.sourceIp(),f.destinationIp(),f.sourcePort(),f.destinationPort(),f.protocol(),f.durationMicros(),f.packetsPerSecond(),f.bytesPerSecond(),"BENIGN");
            check(changed.detect(f).equals(changed.detect(different)),"Ground-truth label leakage");
            var moments=new StatisticalDetector.Moments();
            for(int i=0;i<100;i++) moments.add(i%2+1);
            check(moments.unusual(10000,3),"Statistical outlier");
            Path zipped=temp.resolve("flows.zip");
            try(var out=new ZipOutputStream(Files.newOutputStream(zipped))) {
                out.putNextEntry(new ZipEntry("Monday.csv")); out.write((header+lines).getBytes(StandardCharsets.UTF_8)); out.closeEntry();
            }
            check(service.read(zipped,x->{}).equals(parsed),"ZIP parsing");
            var sample=service.scan(null,DetectionSettings.defaults(),"tester");
            check(sample.summary().valid()+sample.summary().invalid()==150,"Real sample row count");
            check(sample.summary().withSourceIp()==0,"No fabricated IP metadata");
            check(sample.tp()+sample.fp()+sample.fn()+sample.tn()==sample.summary().valid(),"Sample metrics consistent");
            TriageEngine triage=new TriageEngine(new RiskPolicy());
            scan.queued().forEach(triage::addAlert);
            triage.assessUnassessed();
            check(triage.countByRisk(NetworkAlert.Risk.HIGH)==1 && triage.countByRisk(NetworkAlert.Risk.MEDIUM)==2,"HITL routing");
            store.saveAlerts(triage.allAlerts());
            check(store.loadAlerts().size()==3,"Flagged alert persistence");
            var auth=new AuthService(store);
            User admin=auth.createUser("lead.one","Vx9!Lm2#Qp6Z".toCharArray(),true);
            User admin2=auth.createAccount(admin,"lead.two","Jt8$Nr3!Wm5K".toCharArray(),true).user();
            User analyst=auth.createAccount(admin,"analyst.one","Hy6%Bc2^Kv9P".toCharArray(),false).user();
            try {auth.deleteAccount(analyst,admin2.getUsername()); throw new AssertionError("Analyst deletion allowed");}
            catch(UnauthorizedRoleException expected) {}
            try {auth.deleteAccount(admin,admin.getUsername()); throw new AssertionError("Self deletion allowed");}
            catch(IllegalArgumentException expected) {}
            auth.deleteAccount(admin,admin2.getUsername());
            var restored=new AuthService(store);
            try {restored.login(admin2.getUsername(),"Jt8$Nr3!Wm5K".toCharArray());throw new AssertionError("Deleted account login");}
            catch(AuthenticationException expected) {}
            try {restored.validateNewUsername(admin2.getUsername());throw new AssertionError("Deleted username reused");}
            catch(IllegalArgumentException expected) {}
            AuditLedger ledger=new AuditLedger(temp.resolve("audit_ledger.txt"));
            ledger.append("tester","TEST","archive");
            Path archive=ledger.rotate("tester",false);
            check(Files.isRegularFile(archive),"Archive missing");
            new AuditLedger(archive).verify();
            ledger.verify();
            ledger.rotate("tester",true);
            ledger.verify();
            check(ledger.recent(10).size()==1 && ledger.recent(1).get(0).contains("AUDIT_PURGE"),"Purge marker missing");
            System.out.printf(Locale.ROOT,"Bundled sample: valid=%d invalid=%d flagged=%d TP=%d FP=%d FN=%d TN=%d%n",
                    sample.summary().valid(),sample.summary().invalid(),sample.flagged(),sample.tp(),sample.fp(),sample.fn(),sample.tn());
            System.out.println("Traffic analysis tests: PASS");
        } finally {
            try(var paths=Files.walk(temp)) { for(Path p:paths.sorted(Comparator.reverseOrder()).toList()) Files.deleteIfExists(p); }
        }
    }
}
