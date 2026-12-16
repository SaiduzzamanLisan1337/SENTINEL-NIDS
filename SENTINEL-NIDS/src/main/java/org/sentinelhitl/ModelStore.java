package org.sentinelhitl;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

/** Validated, versioned flat-file model. User override takes precedence over bundled trained model. */
public final class ModelStore {
    private final Path file;
    public ModelStore(Path runtimeDir) {file=runtimeDir.resolve("nids-model.properties");}
    public AnomalyClassifier load() throws IOException {
        if(Files.exists(file)) try(var in=Files.newInputStream(file)){return read(in);}
        try(var in=ModelStore.class.getResourceAsStream("/model/nids-model.properties")) {
            if(in==null) throw new IOException("No trained model. Ask an administrator to train first.");
            return read(in);
        }
    }
    public void save(AnomalyClassifier m) throws IOException {write(file,m);}
    public static AnomalyClassifier read(InputStream in) throws IOException {
        Properties p=new Properties();
        try {
            p.load(in);
            if(!"1".equals(p.getProperty("format.version")) || !"gaussian-nb-log1p".equals(p.getProperty("algorithm")) ||
                    !String.join(",",AnomalyClassifier.FEATURES).equals(p.getProperty("features"))) throw new IllegalArgumentException("Incompatible model schema");
            double[][] means=new double[2][3], vars=new double[2][3]; double[] priors=new double[2];
            for(int c=0;c<2;c++) {
                String cl=c==0?"benign":"attack";
                priors[c]=number(p,cl+".prior");
                for(int j=0;j<3;j++) {
                    String key=cl+"."+AnomalyClassifier.FEATURES.get(j);
                    means[c][j]=number(p,key+".mean"); vars[c][j]=number(p,key+".variance");
                }
            }
            return new AnomalyClassifier(means,vars,priors,number(p,"threshold"),p.getProperty("model.id"));
        } catch(IllegalArgumentException e){throw new IOException("Invalid model: "+e.getMessage(),e);}
    }
    private static double number(Properties p,String key){String s=p.getProperty(key);if(s==null)throw new IllegalArgumentException("Missing "+key);return Double.parseDouble(s);}
    public static void write(Path path, AnomalyClassifier model) throws IOException {
        List<String> lines=new ArrayList<>();
        lines.add("format.version=1"); lines.add("algorithm=gaussian-nb-log1p");
        lines.add("features="+String.join(",",AnomalyClassifier.FEATURES)); lines.add("model.id="+model.id());
        lines.add("threshold="+model.threshold()); model.parameters().forEach((k,v)->lines.add(k+"="+v));
        atomicWrite(path,lines);
    }
    static void atomicWrite(Path file,List<String> lines) throws IOException {
        Path target=file.toAbsolutePath(); Files.createDirectories(target.getParent());
        Path tmp=Files.createTempFile(target.getParent(),"nids-",".tmp");
        try {
            Files.write(tmp,lines,StandardCharsets.UTF_8);
            try{Files.move(tmp,target,StandardCopyOption.ATOMIC_MOVE,StandardCopyOption.REPLACE_EXISTING);}
            catch(AtomicMoveNotSupportedException e){Files.move(tmp,target,StandardCopyOption.REPLACE_EXISTING);}
        } finally{Files.deleteIfExists(tmp);}
    }
}
