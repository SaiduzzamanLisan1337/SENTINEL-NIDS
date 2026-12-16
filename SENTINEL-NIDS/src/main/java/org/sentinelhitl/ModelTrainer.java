package org.sentinelhitl;

import java.io.IOException;
import java.nio.file.*;
import java.util.*;

/** Two streaming passes. Identical model-feature triples always share a partition.
 * 70% fit, 15% calibration (threshold selection), 15% untouched evaluation. */
public final class ModelTrainer {
    private static final int BINS=1000;
    private static final class Stats {
        long n; final double[] mean=new double[3],m2=new double[3];
        void add(double[] x){n++;for(int j=0;j<3;j++){double delta=x[j]-mean[j];mean[j]+=delta/n;m2[j]+=delta*(x[j]-mean[j]);}}
        double[] variance(){return Arrays.stream(m2).map(v->Math.max(1e-6,v/n)).toArray();}
    }
    public record Metrics(long tp,long fp,long fn,long tn) {
        public double recall(){return ratio(tp,tp+fn);} public double fpr(){return ratio(fp,fp+tn);}
        public double precision(){return ratio(tp,tp+fp);} public double f1(){return ratio(2.0*tp,2.0*tp+fp+fn);}
        public double balancedAccuracy(){return (recall()+1-fpr())/2;}
        private static double ratio(double a,double b){return b==0?0:a/b;}
        public String text(){return String.format(Locale.ROOT,"TP=%d FP=%d FN=%d TN=%d | precision=%.6f recall=%.6f F1=%.6f FPR=%.6f balanced_accuracy=%.6f",tp,fp,fn,tn,precision(),recall(),f1(),fpr(),balancedAccuracy());}
    }
    public record Result(AnomalyClassifier model,FlowParser.Counts rows,long trainBenign,long trainAttack,
                         Metrics calibration,Metrics test) {
        public List<String> report(){return List.of("model_id="+model.id(),"algorithm=Gaussian Naive Bayes (log1p)",
                "split=70/15/15 deterministic feature-group hash; duplicate triples remain in same partition; not temporal/external validation",
                "files="+rows.files(),"valid="+rows.valid(),"invalid="+rows.invalid(),"train_benign="+trainBenign,"train_attack="+trainAttack,
                "threshold="+model.threshold(),"calibration="+calibration.text(),"test="+test.text(),
                "Scores are model posteriors, not empirically calibrated probabilities. Results are dataset-specific.");}
    }
    public Result train(Path source) throws IOException {
        Stats[] stats={new Stats(),new Stats()}; FlowParser parser=new CicIdsTrainingParser();
        FlowParser.Counts rows=parser.read(source,r->{if(partition(r.flow())==0)stats[r.attack()?1:0].add(r.flow().features());});
        if(stats[0].n<2||stats[1].n<2)throw new IOException("Training partition needs at least two flows of each class");
        double total=stats[0].n+stats[1].n;
        AnomalyClassifier fitted=new AnomalyClassifier(new double[][]{stats[0].mean,stats[1].mean},new double[][]{stats[0].variance(),stats[1].variance()},
                new double[]{stats[0].n/total,stats[1].n/total},.5,UUID.randomUUID().toString());
        long[][][] hist=new long[2][2][BINS+1];
        FlowParser.Counts second=parser.read(source,r->{int s=partition(r.flow());if(s!=0){int bin=scoreBin(fitted.score(r.flow()));hist[s-1][r.attack()?1:0][bin]++;}});
        if(!rows.equals(second))throw new IOException("Training source changed between passes");
        for(long[][] h:hist)for(long[] a:h)if(Arrays.stream(a).sum()==0)throw new IOException("Calibration/test partition needs both classes; use more training data");
        double best=-1;int chosen=500;
        for(int i=1;i<=BINS;i++) {
            Metrics m=metrics(hist[0],i); double utility=m.balancedAccuracy();
            if(utility>best+1e-12 || (Math.abs(utility-best)<=1e-12 && i>chosen)){best=utility;chosen=i;}
        }
        AnomalyClassifier model=fitted.withThreshold(chosen/(double)BINS);
        return new Result(model,rows,stats[0].n,stats[1].n,metrics(hist[0],chosen),metrics(hist[1],chosen));
    }
    private static int scoreBin(double score){int b=Math.min(BINS,(int)Math.floor(score*BINS));while(b>0&&score<b/(double)BINS)b--;return b;}
    private static Metrics metrics(long[][] h,int threshold){long tp=0,fp=0,fn=0,tn=0;for(int i=0;i<=BINS;i++){if(i>=threshold){tp+=h[1][i];fp+=h[0][i];}else{fn+=h[1][i];tn+=h[0][i];}}return new Metrics(tp,fp,fn,tn);}
    static int partition(NetworkFlow f){
        long h=mix(f.durationMicros());h=mix(h^Double.doubleToLongBits(f.packetsPerSecond()));h=mix(h^Double.doubleToLongBits(f.bytesPerSecond()));
        int bucket=(int)Long.remainderUnsigned(h,100);return bucket<70?0:bucket<85?1:2;
    }
    private static long mix(long x){x=(x^(x>>>30))*0xbf58476d1ce4e5b9L;x=(x^(x>>>27))*0x94d049bb133111ebL;return x^(x>>>31);}
    /** Standalone developer training utility; the application exposes the same trainer through admin login. */
    public static void main(String[] args) throws IOException {
        if(args.length!=3){System.err.println("Usage: ModelTrainer <training CSV/ZIP/directory> <model.properties> <report.txt>");System.exit(2);}
        Result r=new ModelTrainer().train(Path.of(args[0]));ModelStore.write(Path.of(args[1]),r.model());
        ModelStore.atomicWrite(Path.of(args[2]),r.report());r.report().forEach(System.out::println);
    }
}
