# SENTINEL-NIDS 4.1.0

**A general-purpose, offline Network Intrusion Detection System (NIDS)** built with Java SE 17 and object-oriented programming. This is the successor to SENTINEL-HITL v3.0. CIC-IDS-2017 is a labeled **training/calibration resource only**; the operational detector consumes independent, unlabeled flow records. The repository includes a real statistical model trained from the eight CSV files in the newly supplied CICIDS2017.zip archive, so inference works immediately and offline, without that archive, Python, databases, or third-party Java libraries.

> Educational prototype, not a production security control. Scores are Gaussian Naive Bayes model posteriors, not verified real-world probabilities. A likely-benign prediction does not establish that traffic is safe.

## Release packages

The local package contains the original uploaded training archive in the correct folder, plus a precompiled JAR in `target/` for immediate execution. The lightweight GitHub-ready package contains the same source and freshly trained model but omits the full dataset. Neither the raw training archive nor its extracted rows are needed for ordinary detection.

## Requirements and quick start

- JDK 17 or later (`java -version`, `javac -version`). Linux/macOS Bash or Windows PowerShell. Maven is optional.
- From the source repository:

```bash
bash scripts/build-and-test.sh
bash run.sh
```

Windows: `powershell -ExecutionPolicy Bypass -File scripts/build-and-test.ps1`, then `java -jar target/sentinel-nids-4.1.0.jar`.

For Maven: `mvn test`, `mvn package`, then `java -jar target/sentinel-nids-4.1.0.jar`. The Maven test lifecycle runs four main-based suites through exec-maven-plugin; no external test framework is needed. For IntelliJ, open `pom.xml`, select JDK 17, and run `org.sentinelhitl.MainApp`.

A standalone JAR can be run from any directory:

```bash
java -jar sentinel-nids-4.1.0.jar
# Choose a separate state directory if desired:
java -Dsentinel.dataDir=./demo-state -jar sentinel-nids-4.1.0.jar
```

Choose **2 Create first administrator** on the first launch, save the one-time recovery code privately, then log in. Use a unique strong password of at least 12 characters. There are no default credentials. The program uses Scanner when no interactive Java Console is available (input may be visible in an IDE). `:cancel` cancels prompts.

## Roles and operation

| Role | Menu operations |
|---|---|
| SOC lead administrator | 4 create analyst, 11 create administrator, 15 list/delete accounts, 17 train/calibrate model, 14 configure alert sensitivity, 12 general network intrusion detection, 7 SOC routing thresholds, 5 adjudication, 6 reliability, 8 audit verification, 16 archive/purge audit |
| Security analyst | 6 general network intrusion detection, 1 view alerts, 2 review next priority alert, 3 feedback history, 4 reliability |

In **Network intrusion detection**: 1 scan an unlabeled CSV/TXT flow log (blank path uses the independent bundled example); 2 classify one manually entered flow; 3 filter saved incidents by IPv4/protocol/minimum score; 4 export CSV summary and incident reports; 5 inspect the active learned parameters. Analysts cannot train or change the model threshold. Multiple accounts per role are supported. Deleting the signed-in administrator or the final administrator is prohibited. The original pre-scored SOC sample import is retained as an optional workflow demonstration, explicitly separate from NIDS scoring.

## Runtime input contract (dataset-independent)

Standard CSV header, also supported as a tab-separated TXT file:

```csv
src_ip,dst_ip,src_port,dst_port,protocol,duration_us,packets_per_second,bytes_per_second
192.0.2.10,198.51.100.20,51000,443,TCP,120000,24,14000
```

Only the last three metric columns are mandatory. Use `duration_us` in microseconds, bidirectional packets per second and bytes per second (not bits/s). Source/destination IPv4, ports and protocol are optional context. Missing metadata is displayed as `N/A` or blank; it is never fabricated and never influences the trained score. Choose custom column mapping in the menu for different header names and duration units (us/ms/s). Inputs must already be flow summaries; arbitrary raw messages, live packets and unstructured text require upstream normalization. The parser rejects malformed numbers, nonfinite/negative metrics, invalid IPv4/port metadata and known label headers. It skips invalid rows and reports counts. Each physical line is one CSV record. The example in `sample_data/generic_traffic.csv` is synthetic/unlabeled and independent of CIC-IDS-2017; `sample_data/vendor_traffic.txt` demonstrates alternative tab-separated headings.

## Learning and classification

1. **Training only:** `CicIdsTrainingParser` reads labeled CSV, ZIP or directory data. It trims header whitespace, accepts known CIC labels, rejects invalid values in the selected three metrics, and maps BENIGN vs. supported attack families to two classes.
2. **Feature contract:** log1p of duration (microseconds), packets/s, bytes/s. No IPs, ports, protocol, timestamps, source file names, labels, or identifiers are classifier features.
3. **Fitting:** two streaming passes, Welford online class means/variances, empirical class priors, variance floor 1e-6. Exact normalized raw feature triples are assigned to the same split by deterministic hash (approximately 70% fit, 15% threshold selection, 15% held-out evaluation). Duplicate rows are retained within their split. This is not session/day-separated external validation.
4. **Threshold selection:** choose the best calibration-set balanced accuracy over thresholds 0.001 to 1.000, favoring the higher threshold for a tie. This is operating-point calibration, not probability calibration. The held-out test partition does not select the threshold.
5. **Inference:** the saved Gaussian Naive Bayes parameters are loaded; a flow receives a score computed from class log-likelihoods and the learned priors. At or above the active threshold it is suspicious; below it, likely benign. There is no fitting to the operational log and no need for any CIC file.
6. **SOC workflow:** all suspicious incidents are persisted. The first 1,000 flagged rows per scan are also forwarded to the original risk/priority workflow with the learned score and an explicitly unassessed impact placeholder (severity 5); SOC risk rules are distinct from the binary detection threshold. Analysts submit independent reviews; leads adjudicate and review reliability summaries. Human decisions do not silently retrain the classifier.

### Actual full supplied archive training

| Measure | Value |
|---|---:|
| CSV files | 8 |
| Valid rows | 2,827,761 |
| Rejected rows | 2,982 |
| Fit rows | 2,002,216 |
| Calibration rows | 397,792 |
| Held-out test rows | 427,753 |
| Selected score threshold | 0.274 |
| Test recall | 45.41% |
| Test precision | 37.70% |
| Test F1 | 41.20% |
| Test false-positive rate | 18.94% |

See `docs/FULL_DATASET_TRAINING.txt` for the actual confusion counts, provenance and methodology. These modest metrics are important limitations: the three-feature classroom model misses many attacks and generates false alarms. New networks can differ considerably from CIC-IDS-2017. The independent example has no ground truth and is not a detection accuracy test.

### Retrain (administrator or reproducible developer command)

The local distribution already includes the supplied archive at `dataset/CICIDS2017/CICIDS2017.zip`. In the lightweight GitHub distribution, copy your ZIP to that location (or obtain the dataset from <https://www.unb.ca/cic/datasets/ids-2017.html>). Extracted CSVs in `dataset/CICIDS2017/` or directly in `dataset/` also work. In the running app log in as admin, select **17**, press Enter to accept the detected data source (or enter a different path), and type `TRAIN`. All dataset files are ignored by Git. The new model replaces the active model only after successful fitting and report generation. To regenerate the bundled release model from source:

```bash
bash scripts/build-and-test.sh
java -Xmx512m -cp target/classes org.sentinelhitl.ModelTrainer \
  dataset/CICIDS2017/CICIDS2017.zip \
  src/main/resources/model/nids-model.properties \
  docs/FULL_DATASET_TRAINING.txt
bash scripts/build-and-test.sh
```

This developer command writes the explicitly named output paths; the interactive application is role-controlled. The numeric parameters and split are deterministic for the same ordered archive, while a new training run generates a new model UUID. For a small training smoke run, use `sample_data/cicids2017_sample.csv` instead of the full ZIP; its skewed 150 rows are not suitable as a deployment model.

## OOP, semester concepts and persistence

- `User` abstract base, `SocLeadAdmin` and `SocAnalyst` subclasses: encapsulated account verifiers, role-specific methods and polymorphic dashboard titles. The role class names are retained from v3.
- `NetworkFlow`, `FlowParser`, `CicIdsTrainingParser`, `GenericLogParser`: immutable normalized records, interface and interchangeable parser adapters.
- `AnomalyClassifier`, `ModelTrainer`, `ModelStore`: statistical scoring, learning/calibration and model serialization. `NidsService`, `NidsConsoleApp`, `MainApp`: inference strategy, menus/session coordination and reports.
- `AuthService`, `FilePersistenceManager`, `TriageEngine`, `AuditLedger`, `FeedbackManager`, `AnalystReliabilityService`: original modular SOC services.
- Collections: `HashMap` users/indexes, `ArrayList` records and bounded queue transfer, `TreeMap` ordered learned parameters, `HashSet` unique flagged IPs, `PriorityQueue` SOC reviews. Iterators safely remove queue entries; wrapper types parse metrics; regex validates usernames, IPv4, ports and password patterns; custom exceptions and try-with-resources handle failures. Streams/lambdas aggregate records and format reports; polymorphic parser adapters and separate scoring service demonstrate design patterns.
- Runtime state: `data/users.csv`, `alerts.csv`, `feedback.csv`, `adjudications.csv`, `audit_ledger.txt`, `nids-model.properties` (if overridden), `model_reports/`, `nids_scans/`. All ignored by Git. The app locks a state directory to one running JVM; multiple users are supported across authenticated sessions, not concurrent servers. Model/major state updates use atomic replacement where supported. File-system access is the security boundary; the audit chain is tamper-evident, not immutable. A crash between report, SOC state and audit writes can leave partially completed operations; no database transaction is claimed.

No GUI, web framework, live packet capture, external SQL/NoSQL database, Python, deep-learning framework, attack-family prediction, automatic blocking or production deployment is included. See `docs/ARCHITECTURE.md`, `docs/DEMO_GUIDE.md`, `docs/CICIDS2017_GUIDE.md`, `docs/TEST_RESULTS.md`, `docs/GITHUB.md`, and `SECURITY.md`.
