package org.sentinelhitl;

import java.util.*;

/** Pure Java Gaussian Naive Bayes on log1p(duration_us, packets/s, bytes/s).
 * The output is a model score, not a guaranteed calibrated probability. */
public final class AnomalyClassifier {
    public static final List<String> FEATURES = List.of("duration_us", "packets_per_second", "bytes_per_second");
    private final double[][] means, variances;
    private final double[] priors;
    private final double threshold;
    private final String id;
    public AnomalyClassifier(double[][] means, double[][] variances, double[] priors, double threshold, String id) {
        if (means.length!=2 || variances.length!=2 || priors.length!=2 || !Double.isFinite(threshold) || threshold<=0 || threshold>1 ||
                id==null || !id.matches("[a-zA-Z0-9-]{1,80}")) throw new IllegalArgumentException("Invalid model metadata");
        this.means=new double[2][3]; this.variances=new double[2][3]; this.priors=priors.clone();
        this.threshold=threshold; this.id=id;
        if(Math.abs(priors[0]+priors[1]-1)>1e-9) throw new IllegalArgumentException("Invalid priors");
        for(int c=0;c<2;c++) {
            if(!Double.isFinite(priors[c])||priors[c]<=0||priors[c]>=1||means[c].length!=3||variances[c].length!=3)
                throw new IllegalArgumentException("Invalid class profile");
            for(int j=0;j<3;j++) {
                if(!Double.isFinite(means[c][j])||!Double.isFinite(variances[c][j])||variances[c][j]<=0)
                    throw new IllegalArgumentException("Invalid model feature profile");
                this.means[c][j]=means[c][j]; this.variances[c][j]=variances[c][j];
            }
        }
    }
    public double score(NetworkFlow flow) {
        double[] x=flow.features(); double[] ll={Math.log(priors[0]),Math.log(priors[1])};
        for(int c=0;c<2;c++) for(int j=0;j<3;j++) {
            double delta=x[j]-means[c][j], v=variances[c][j];
            ll[c]-=0.5*(Math.log(2*Math.PI*v)+delta*delta/v);
        }
        double diff=ll[1]-ll[0];
        return diff>=0 ? 1/(1+Math.exp(-diff)) : Math.exp(diff)/(1+Math.exp(diff));
    }
    public boolean suspicious(NetworkFlow flow) {return score(flow)>=threshold;}
    public double threshold() {return threshold;}
    public String id(){return id;}
    public AnomalyClassifier withThreshold(double value){return new AnomalyClassifier(means,variances,priors,value,id);}
    public Map<String,Double> parameters() {
        Map<String,Double> p=new TreeMap<>();
        for(int c=0;c<2;c++) {
            String cl=c==0?"benign":"attack";
            p.put(cl+".prior",priors[c]);
            for(int j=0;j<3;j++) {
                p.put(cl+"."+FEATURES.get(j)+".mean",means[c][j]);
                p.put(cl+"."+FEATURES.get(j)+".variance",variances[c][j]);
            }
        }
        return Collections.unmodifiableMap(p);
    }
}
