package org.sentinelhitl;

import java.io.*;
import java.nio.file.*;
import java.util.*;
import java.util.zip.*;

/** Regression tests for the new dataset-independent inference and training boundary. */
public final class NidsWorkflowTest {
    private static void check(boolean condition,String message){if(!condition)throw new AssertionError(message);}
    public static void main(String[] args) throws Exception {
        Path root=Files.createTempDirectory("nids-tests-");
        try {
            ModelStore store=new ModelStore(root);AnomalyClassifier bundled=store.load();
            check(bundled.parameters().size()==14,"Missing learned statistics");
            NetworkFlow sample=new NetworkFlow("192.0.2.1","198.51.100.2",1000,443,"tcp",500000,5,20);
            check(Double.isFinite(bundled.score(sample)),"Non-finite score");
            NetworkFlow equivalent=new NetworkFlow("192.0.2.99",null,9999,null,"UDP",500000,5,20);
            check(bundled.score(sample)==bundled.score(equivalent),"Metadata must not affect classifier");
            store.save(bundled.withThreshold(.2));AnomalyClassifier loaded=new ModelStore(root).load();
            check(loaded.threshold()==.2&&loaded.score(sample)==bundled.score(sample),"Model restart roundtrip");
            Path csv=root.resolve("vendor.txt");Files.writeString(csv,"elapsed\tpps\tbps\tfrom\tto\tsport\tdport\tproto\n500\t5\t20\t192.0.2.1\t198.51.100.2\t1000\t443\ttcp\n500\tInfinity\t20\t\t\t\t\t\n500\t5\t20\t999.0.0.1\t\t\t\t\n");
            GenericLogParser parser=new GenericLogParser(new GenericLogParser.Mapping("elapsed","pps","bps","from","to","sport","dport","proto",1000));
            List<NetworkFlow> flows=new ArrayList<>();FlowParser.Counts counts=parser.read(csv,row->{check(row.attack()==null,"Runtime label leak");flows.add(row.flow());});
            check(counts.valid()==1&&counts.invalid()==2&&flows.get(0).equals(sample),"Generic mapping, unit conversion, malformed rows");
            NidsService service=new NidsService(root);NidsService.Scan scan=service.scan(csv,parser,bundled.withThreshold(.000001),"analyst01");
            check(scan.valid()==1&&scan.flagged()==1&&scan.queued().size()==1,"ML inference did not produce expected alert");
            check(scan.queued().get(0).getDatasetLabel().isEmpty(),"Training ground truth leaked into alert");
            check(scan.queued().get(0).getScore()==bundled.score(sample),"Alert score not model backed");
            check(NidsService.filter(scan.directory(),"192.0.2.1","TCP",0,s->{})==1,"History filters");
            check(new NidsService(root).history().size()==1,"Persistent scan history");
            NidsService.Scan manual=service.manual(sample,bundled.withThreshold(.000001),"analyst01");
            check(manual.flagged()==1&&manual.queued().get(0).getScore()==scan.queued().get(0).getScore(),"Manual/file parity");
            Path labeled=root.resolve("labeled.csv");Files.writeString(labeled,"duration_us,packets_per_second,bytes_per_second,Label\n1,1,1,BENIGN\n");
            boolean rejected=false;try{new GenericLogParser(GenericLogParser.Mapping.standard()).read(labeled,r->{});}catch(IOException e){rejected=true;}check(rejected,"Labeled runtime file accepted");
            // Synthetic labeled fixture checks learning behavior, not dataset accuracy.
            Path training=root.resolve("training.zip");StringBuilder data=new StringBuilder(" Flow Duration, Flow Packets/s, Flow Bytes/s, Label\n");
            for(int i=1;i<=300;i++){
                data.append(1000+i).append(',').append(10+i%7).append(',').append(50+i%17).append(",BENIGN\n");
                data.append(10000000+i*111).append(',').append(10000+i%17).append(',').append(900000+i*53).append(",DDoS\n");
            }
            data.append("0,Infinity,2,BENIGN\n0,2,NaN,DDoS\n");
            try(var out=new ZipOutputStream(Files.newOutputStream(training))){out.putNextEntry(new ZipEntry("fixture.csv"));out.write(data.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));out.closeEntry();}
            // User-provided training data can be a ZIP or loose CSV files in the project.
            Path project=root.resolve("project"), dataset=project.resolve("dataset"), nested=dataset.resolve("CICIDS2017");
            Files.createDirectories(nested);
            check(ProjectPaths.findTrainingSource(project).isEmpty(),"Empty dataset detected");
            Files.writeString(dataset.resolve("Monday.csv"),data.toString());
            check(ProjectPaths.resolveTrainingSource(project,"").equals(dataset),"Direct CSV directory not detected");
            Files.writeString(nested.resolve("Monday.csv"),data.toString());
            check(ProjectPaths.resolveTrainingSource(project,"").equals(nested),"Nested CSV directory not detected");
            Path localArchive=nested.resolve("CICIDS2017.zip");Files.copy(training,localArchive);
            check(ProjectPaths.resolveTrainingSource(project,"").equals(localArchive),"Archive not preferred over loose rows");
            check(ProjectPaths.resolveTrainingSource(project,"dataset/Monday.csv").equals(dataset.resolve("Monday.csv")),"Explicit relative path ignored");
            ModelTrainer.Result autoFit=new ModelTrainer().train(ProjectPaths.resolveTrainingSource(project,""));
            check(autoFit.rows().files()==1&&autoFit.rows().valid()==600,"Automatic training path counted duplicate data");
            ModelTrainer.Result fit=new ModelTrainer().train(training);check(fit.rows().valid()==600&&fit.rows().invalid()==2,"Training sanitation");
            check(fit.test().recall()>.95&&fit.test().fpr()<.05,"Training failed to learn separable fixture");
            check(fit.trainBenign()+fit.trainAttack()+fit.calibration().tp()+fit.calibration().fp()+fit.calibration().tn()+fit.calibration().fn()+fit.test().tp()+fit.test().fp()+fit.test().tn()+fit.test().fn()==600,"Partition coverage");
            store.save(fit.model());check(new ModelStore(root).load().score(sample)==fit.model().score(sample),"Trained model save and restore");
            // Training and sensitivity must be restricted to admins even when invoked directly.
            var persistence=new FilePersistenceManager(root);var ledger=new AuditLedger(root.resolve("audit_ledger.txt"));var engine=new TriageEngine(new RiskPolicy());
            var noInput=new ConsoleInput(new ByteArrayInputStream(new byte[0]),false,false);
            var workspace=new NidsConsoleApp(root,noInput,persistence,ledger,engine);
            var analyst=new SocAnalyst("id","analyst01","","" );
            workspace.train(analyst);workspace.configure(analyst);check(store.load().id().equals(fit.model().id()),"Analyst altered model");
            for(var a:scan.queued())engine.addAlert(a);engine.assessUnassessed();persistence.saveAlerts(engine.allAlerts());
            check(persistence.loadAlerts().size()==1&&persistence.loadAlerts().get(0).getScore()==scan.queued().get(0).getScore(),"SOC handoff persistence");
            // Corrupted model must fail closed, not silently revert to a different model.
            Files.writeString(root.resolve("nids-model.properties"),"format.version=1\n");rejected=false;try{store.load();}catch(IOException e){rejected=true;}check(rejected,"Corrupt active model accepted");
            System.out.println("NIDS training and generic inference tests: PASS");
        } finally {try(var paths=Files.walk(root)){for(Path p:paths.sorted(Comparator.reverseOrder()).toList())Files.deleteIfExists(p);}}
    }
}
