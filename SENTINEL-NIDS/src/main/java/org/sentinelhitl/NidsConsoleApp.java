package org.sentinelhitl;

import java.io.IOException;
import java.nio.file.*;
import java.util.*;

/** Authenticated NIDS workspace. MainApp retains role sessions and SOC adjudication. */
public final class NidsConsoleApp {
    private final ConsoleInput input;
    private final ModelStore models;
    private final NidsService detector;
    private final FilePersistenceManager persistence;
    private final AuditLedger ledger;
    private final TriageEngine triage;
    private final Path data;
    private final Path projectRoot;
    public NidsConsoleApp(Path data,ConsoleInput input,FilePersistenceManager persistence,AuditLedger ledger,TriageEngine triage) throws IOException {
        this(data,input,persistence,ledger,triage,Path.of(".").toAbsolutePath().normalize());
    }
    public NidsConsoleApp(Path data,ConsoleInput input,FilePersistenceManager persistence,AuditLedger ledger,TriageEngine triage,Path projectRoot) throws IOException {
        this.data=data;this.input=input;this.persistence=persistence;this.ledger=ledger;this.triage=triage;this.projectRoot=projectRoot;
        models=new ModelStore(data);detector=new NidsService(data);
    }
    private String ask(String prompt){return input.readLine(prompt,false);}
    private String defaultValue(String prompt,String fallback){String v=ask(prompt+" ["+fallback+"]: ");return v.isBlank()?fallback:v;}
    private void requireAdmin(User actor) throws UnauthorizedRoleException {if(!(actor instanceof SocLeadAdmin))throw new UnauthorizedRoleException("Administrator role required");}
    public void train(User actor) {
        try {
            requireAdmin(actor);
            System.out.println("TRAINING ONLY: labeled CIC-IDS-2017 CSV / ZIP / directory. Existing model remains active until training succeeds.");
            var local=ProjectPaths.findTrainingSource(projectRoot);
            local.ifPresent(path -> System.out.println("Detected local training data: "+path));
            Path source=ProjectPaths.resolveTrainingSource(projectRoot,ask(local.isPresent()
                    ? "Training data path [Enter for detected dataset]: " : "Training data path (CSV, ZIP or directory): "));
            if(!Files.exists(source))throw new IOException("Training data not found: "+source);
            System.out.println("Training source: "+source);
            if(!ask("Type TRAIN to replace active model: ").equals("TRAIN"))return;
            System.out.println("Fitting Gaussian Naive Bayes and selecting threshold on held-out records...");
            ModelTrainer.Result result=new ModelTrainer().train(source);
            Path report=data.resolve("model_reports").resolve(result.model().id()+".txt");
            ModelStore.atomicWrite(report,result.report());models.save(result.model());
            ledger.append(actor.getUsername(),"NIDS_MODEL_TRAINED","model="+result.model().id()+",valid="+result.rows().valid());
            result.report().forEach(System.out::println);System.out.println("Saved active model and report: "+report);
        } catch(IOException | IllegalArgumentException | UnauthorizedRoleException e){System.out.println("Training rejected: "+e.getMessage());}
    }
    public void configure(User actor){
        try {
            requireAdmin(actor);AnomalyClassifier m=models.load();
            System.out.println("Current alert score threshold: "+m.threshold());
            double t=Double.parseDouble(ask("New threshold (>0 to 1; lower = more sensitive): "));
            models.save(m.withThreshold(t));ledger.append(actor.getUsername(),"NIDS_THRESHOLD_CHANGED","model="+m.id()+",threshold="+t);
            System.out.println("Threshold saved. New scans use it; existing incident records are unchanged.");
        }catch(IOException | IllegalArgumentException | UnauthorizedRoleException e){System.out.println("Threshold rejected: "+e.getMessage());}
    }
    public void run(User actor){
        while(true){
            System.out.println("\n========== NETWORK INTRUSION DETECTION ==========");
            try{AnomalyClassifier m=models.load();System.out.println("Model: "+m.id()+" | Alert threshold: "+m.threshold());}
            catch(IOException e){System.out.println(e.getMessage());}
            System.out.println("1 Scan unlabeled CSV/TXT flow log\n2 Classify manual flow\n3 Search/filter saved incidents\n4 Export incident summary reports\n5 Show active statistical model\n0 Back");
            try{
                switch(ask("Select option: ")){
                    case "1" -> scan(actor);
                    case "2" -> manual(actor);
                    case "3" -> search(actor);
                    case "4" -> export(actor);
                    case "5" -> {AnomalyClassifier m=models.load();System.out.println("Gaussian Naive Bayes, log1p features; score is not a calibrated real-world probability.");m.parameters().forEach((k,v)->System.out.printf(Locale.ROOT,"%-43s %.8f%n",k,v));}
                    case "0" -> {return;}
                    default -> System.out.println("Invalid option.");
                }
            }catch(InputCancelledException e){System.out.println("Cancelled.");}
            catch(IOException | IllegalArgumentException | InvalidFlowFormatException e){System.out.println("Operation failed: "+e.getMessage());}
        }
    }
    private void scan(User actor) throws IOException {
        AnomalyClassifier m=models.load();String path=ask("Unlabeled CSV/TXT path (blank = bundled independent example): ");
        Path inputFile=null;boolean temp=false;
        try {
            if(path.isBlank()){
                try(var in=NidsConsoleApp.class.getResourceAsStream("/sample_data/generic_traffic.csv")){
                    if(in==null)throw new IOException("Missing bundled example");inputFile=Files.createTempFile("generic-traffic-",".csv");temp=true;Files.copy(in,inputFile,StandardCopyOption.REPLACE_EXISTING);
                }
            }else inputFile=Path.of(path);
            GenericLogParser.Mapping mapping=GenericLogParser.Mapping.standard();
            if(!temp&&ask("Custom column names/duration unit? [y/N]: ").equalsIgnoreCase("y")){
                String d=defaultValue("Duration column","duration_us"),p=defaultValue("Packets/second column","packets_per_second"),b=defaultValue("Bytes/second column","bytes_per_second");
                double factor=switch(defaultValue("Duration unit (us/ms/s)","us").toLowerCase(Locale.ROOT)){case "us"->1;case "ms"->1000;case "s"->1000000;default->throw new IllegalArgumentException("Unsupported duration unit");};
                mapping=new GenericLogParser.Mapping(d,p,b,defaultValue("Source IPv4 column","src_ip"),defaultValue("Destination IPv4 column","dst_ip"),
                        defaultValue("Source port column","src_port"),defaultValue("Destination port column","dst_port"),defaultValue("Protocol column","protocol"),factor);
            }
            complete(detector.scan(inputFile,new GenericLogParser(mapping),m,actor.getUsername()),actor);
        }finally{if(temp&&inputFile!=null)Files.deleteIfExists(inputFile);}
    }
    private void manual(User actor) throws IOException,InvalidFlowFormatException {
        AnomalyClassifier m=models.load();
        NetworkFlow f=GenericLogParser.make(ask("Duration (microseconds): "),ask("Packets/second: "),ask("Bytes/second: "),
                ask("Source IPv4 (optional): "),ask("Destination IPv4 (optional): "),ask("Source port (optional): "),ask("Destination port (optional): "),ask("Protocol (optional): "),1);
        double score=m.score(f);System.out.printf(Locale.ROOT,"Score: %.6f | Decision: %s%n",score,score>=m.threshold()?"SUSPICIOUS":"LIKELY_BENIGN");
        complete(detector.manual(f,m,actor.getUsername()),actor);
    }
    private void complete(NidsService.Scan result,User actor) throws IOException {
        int added=0;for(NetworkAlert a:result.queued())if(triage.addAlert(a))added++;
        triage.assessUnassessed();persistence.saveAlerts(triage.allAlerts());
        ledger.append(actor.getUsername(),"NIDS_SCAN","id="+result.id()+",valid="+result.valid()+",flagged="+result.flagged()+",hitl="+added);
        System.out.printf(Locale.ROOT,"Scan complete: %,d valid | %,d invalid | %,d suspicious | %,d likely benign | %d sent to SOC triage%n",result.valid(),result.invalid(),result.flagged(),result.valid()-result.flagged(),added);
        System.out.println("Saved summary and all flagged incidents: "+result.directory());
        if(result.flagged()>result.queued().size())System.out.println("Only the first "+NidsService.MAX_HITL+" flagged rows enter the SOC queue; all are in incident history.");
    }
    private Path choose() throws IOException {
        List<Path> scans=detector.history();if(scans.isEmpty()){System.out.println("No saved scans.");return null;}
        for(int i=0;i<scans.size();i++)System.out.println((i+1)+" "+scans.get(i).getFileName());
        int n=Integer.parseInt(ask("Scan number: "));if(n<1||n>scans.size())throw new IllegalArgumentException("Invalid scan number");return scans.get(n-1);
    }
    private void search(User actor) throws IOException {
        Path scan=choose();if(scan==null)return;
        String ip=ask("IPv4 (blank = any): "),protocol=ask("Protocol (blank = any): ");double score=Double.parseDouble(defaultValue("Minimum score","0"));
        long[] shown={0};long matches=NidsService.filter(scan,ip,protocol,score,line->{if(shown[0]++<50)System.out.println(line);});
        System.out.println("Matched "+matches+" incidents; showing first 50.");ledger.append(actor.getUsername(),"NIDS_INCIDENT_SEARCH","matches="+matches);
    }
    private void export(User actor) throws IOException {
        Path scan=choose();if(scan==null)return;
        Path base=Path.of(ask("Export directory: "));Files.createDirectories(base);Path dest=base.resolve("sentinel-"+scan.getFileName());Files.createDirectory(dest);
        Files.copy(scan.resolve("incidents.csv"),dest.resolve("incidents.csv"));Files.copy(scan.resolve("summary.csv"),dest.resolve("summary.csv"));
        ledger.append(actor.getUsername(),"NIDS_REPORT_EXPORT",scan.getFileName().toString());System.out.println("Exported: "+dest.toAbsolutePath());
    }
}
