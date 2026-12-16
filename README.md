# SENTINEL-NIDS

**Offline network intrusion detection and analyst review in Java**

**[Object Oriented Programming](https://king-lms.kcg.edu/ultra/courses/_13471_1/outline) · Final Project**

| Student | Details |
| --- | --- |
| Name | Saiduzzaman Md. |
| Student ID | M25W7553 |
| Institution | Kyoto College of Graduate Studies for Informatics, Kyoto, Japan |
| Email | [st262556@m2.kcg.edu](mailto:st262556@m2.kcg.edu) |

SENTINEL-NIDS scores unlabeled network flows, saves suspicious records and lets security analysts review them from a terminal. The application includes a Gaussian Naive Bayes model trained on [CIC-IDS-2017](https://www.unb.ca/cic/datasets/ids-2017.html). You can run your first scan without downloading the dataset, installing Python or configuring a database.

**Version 4.1.0** · Java 17+ · Command-line interface · Local file storage

[Quick start](#quick-start) · [Input format](#input-format) · [Dataset](#dataset) · [Retraining](#retraining) · [Evaluation](#evaluation) · [Development](#development)

> [!IMPORTANT]
> This is an educational prototype for offline analysis. On the held-out test set, it detected 45.41% of labeled attacks. Treat its output as evidence for review. A low score cannot establish that traffic is safe.

## Quick start

Use a **JDK 17 or later** with `java`, `javac` and `jar` on your path. Run commands from the directory containing `pom.xml`. The application has no third-party runtime dependencies.

### Linux or macOS

```bash
bash scripts/build-and-test.sh
java -jar target/sentinel-nids-4.1.0.jar
```

### Windows PowerShell

```powershell
.\scripts\build-and-test.ps1
java -jar target/sentinel-nids-4.1.0.jar
```

### Run your first scan

1. On a fresh installation, select **2 — Create first administrator**. Store the one-time recovery code privately. There are no default credentials.
2. Select **1 — Login** and sign in.
3. Open **12 — Network intrusion detection** as an administrator or **6** as an analyst.
4. Select **1 — Scan unlabeled CSV/TXT flow log**. Press **Enter** at the file prompt to use the bundled example.

Expected output with the packaged model and its default threshold of `0.274`:

```text
Scan complete: 8 valid | 0 invalid | 1 suspicious | 7 likely benign | 1 sent to SOC triage
```

The example is synthetic and unlabeled. It demonstrates the workflow. See [Evaluation](#evaluation) for measurements against known labels.

To keep demonstrations separate from existing accounts and scans, launch the JAR with a dedicated state directory:

```bash
java -Dsentinel.dataDir=./demo-state -jar target/sentinel-nids-4.1.0.jar
```

## Input format

Provide a CSV or tab-separated TXT file with a header and one flow per line. Alternatively, select **2** in the detection menu to enter a single flow.

```csv
src_ip,dst_ip,src_port,dst_port,protocol,duration_us,packets_per_second,bytes_per_second
192.0.2.15,198.51.100.20,51005,80,TCP,10000000,1.5,9
```

| Field | Required | Meaning |
| --- | :---: | --- |
| `duration_us` | Yes | Flow duration in microseconds |
| `packets_per_second` | Yes | Bidirectional packet rate |
| `bytes_per_second` | Yes | Bidirectional byte rate, in bytes per second |
| `src_ip`, `dst_ip` | No | Source and destination IPv4 addresses |
| `src_port`, `dst_port` | No | Source and destination ports |
| `protocol` | No | Protocol used for display and filtering |

Only the three required fields affect the score. For the example above, the packaged model returns `0.335127`, above the default alert threshold.

- **Custom headers:** Choose the custom mapping option for different column names or duration units (`us`, `ms` or `s`). Convert bit rates to bytes per second before import.
- **Validation:** The parser skips and counts invalid rows, including negative or nonfinite measurements. It rejects known label columns in operational input.
- **Scope:** Convert raw packet captures and unstructured logs into flow summaries before scanning. The application does not capture live packets or block connections.

Examples: [Standard CSV](sample_data/generic_traffic.csv) · [Custom tab-separated log](sample_data/vendor_traffic.txt)

## Dataset

**[CIC-IDS-2017 — official dataset information and download](https://www.unb.ca/cic/datasets/ids-2017.html)**

The Canadian Institute for Cybersecurity at the University of New Brunswick collected the dataset from **3–7 July 2017**. It includes packet captures and labeled flow records generated with CICFlowMeter. Monday contains benign traffic. The remaining days include scenarios such as brute force, denial of service, port scanning, web attacks, botnet activity and infiltration.

SENTINEL-NIDS uses the **labeled flow CSV files** for model fitting, threshold selection and evaluation. It groups recognized attack labels into a single attack class. It does not predict individual attack families.

### Prepare the training files

1. Open the [official UNB dataset page](https://www.unb.ca/cic/datasets/ids-2017.html) and follow its download instructions. Choose the machine-learning CSV files. Skip the PCAP files for this project.
2. Check that the files contain `Flow Duration`, `Flow Packets/s`, `Flow Bytes/s` and `Label`. The parser trims spaces in column headings.
3. Place the ZIP containing the eight weekday CSVs at `dataset/CICIDS2017/CICIDS2017.zip`. Alternatively, extract the CSVs into `dataset/CICIDS2017/`. The application prefers a recognized ZIP over loose CSVs.

The local distribution may already contain the archive. Git ignores the raw dataset. The repository includes the [trained model](src/main/resources/model/nids-model.properties) so ordinary scans work without the archive.

**Dataset citation:** Iman Sharafaldin, Arash Habibi Lashkari, and Ali A. Ghorbani. 2018. [Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization](https://doi.org/10.5220/0006639801080116). In *Proceedings of the 4th International Conference on Information Systems Security and Privacy (ICISSP)*, 108–116.

## Retraining

### Update the active model

Sign in as an administrator, choose **17 — Train/calibrate model**, press **Enter** to accept the detected dataset or supply a path, then type `TRAIN`.

A successful run writes `nids-model.properties` and a report under `model_reports/` in the active state directory. The saved model takes precedence over the model packaged in the JAR. Administrator option **14** changes the threshold without refitting. Scanning traffic and submitting reviews do not retrain the classifier.

### Reproduce the training report separately

After building the project, run this command from the repository root. It writes to the ignored `target/` directory and leaves both the packaged and active models unchanged.

```bash
java -Xmx512m -cp target/classes org.sentinelhitl.ModelTrainer \
  dataset/CICIDS2017/CICIDS2017.zip \
  target/retrained-model.properties \
  target/training-report.txt
```

Compare the results with the [release training report](docs/FULL_DATASET_TRAINING.txt). Each run generates a new model ID. Compare the numerical parameters, threshold and confusion counts. Copy any results you want to keep before rebuilding, since the build script clears `target/`.

### How scoring works

1. The trainer validates the selected measurements and labels. A deterministic hash assigns identical measurement triples to the same partition. Repeated rows remain in that partition.
2. The first pass applies `log1p` to each measurement and estimates class priors, means and variances using streaming statistics.
3. The second pass scores the calibration and test partitions. The trainer selects the threshold that maximizes balanced accuracy on the calibration partition.
4. During a scan, the saved classifier flags scores at or above the active threshold. Threshold selection does not calibrate scores into real-world attack probabilities.

## Evaluation

The release used eight CSV files with **2,827,761 accepted rows** and **2,982 rejected rows**. A verification run on 16 December 2026 reproduced the release parameters and confusion counts.

| Partition | Records | Purpose |
| --- | ---: | --- |
| Training | 2,002,216 | Estimate class profiles |
| Calibration | 397,792 | Select the decision threshold |
| Held-out test | 427,753 | Evaluate the selected model |

### Held-out results at threshold 0.274

| Actual class | Predicted suspicious | Predicted likely benign |
| --- | ---: | ---: |
| Attack | 39,153 | 47,077 |
| Benign | 64,699 | 276,824 |

| Precision | Recall | F1 | False-positive rate | Balanced accuracy |
| ---: | ---: | ---: | ---: | ---: |
| 37.70% | 45.41% | 41.20% | 18.94% | 63.23% |

The model missed more attacks than it detected. Related flows from the same day can appear across partitions. These results measure performance within the supplied archive and do not establish performance on another network.

## Analyst workflow

| Role | Permissions |
| --- | --- |
| SOC lead administrator | Manage accounts, train models, adjust thresholds, resolve disputed reviews, inspect analyst reliability and verify the audit ledger |
| Security analyst | Scan logs, classify individual flows, search incidents, export reports and submit reviews with a verdict, confidence and rationale |

Every scan saves `summary.csv` and `incidents.csv` under `data/nids_scans/<scan-id>/` by default. The first **1,000 suspicious flows per scan** also enter the review workflow. Inspect the full incident export for larger scans. The queue uses separate risk and severity rules to prioritize reviews.

In the detection menu, select **3** to filter incidents, **4** to export reports or **5** to inspect model parameters. Analysts can record `ATTACK`, `BENIGN` or `UNSURE`. A lead can adjudicate disagreements.

## Development

Maven provides an alternative to the included build scripts:

```bash
mvn test
mvn package
```

The four test suites cover account and audit behavior, independent analyst reviews, CSV validation, model persistence, role restrictions and operational scoring.

| Component | Responsibility |
| --- | --- |
| `MainApp`, `NidsConsoleApp` | Authentication sessions and console menus |
| `FlowParser`, `CicIdsTrainingParser`, `GenericLogParser` | Separate labeled training input from unlabeled operational logs |
| `ModelTrainer`, `AnomalyClassifier`, `ModelStore` | Fit, score, save and load models |
| `NidsService`, `RiskPolicy`, `TriageEngine` | Persist incidents and prioritize reviews |
| `FeedbackManager`, `AnalystReliabilityService` | Record judgments and compare them with adjudicated outcomes |
| `AuthService`, `FilePersistenceManager`, `AuditLedger` | Manage identities, local state and tamper-evident audit records |

## Security and storage

- Protect the state directory with operating-system permissions. It contains password verifiers, incident details, analyst decisions and audit records. Only one running application can hold its session lock at a time.
- Keep account files, real traffic logs, exports and raw training archives out of version control. Check staged files before publishing.
- The hash chain helps detect changes to audit entries. Protect backups separately because anyone with full write access could replace the entire chain.

[Architecture](docs/ARCHITECTURE.md) · [Dataset guide](docs/CICIDS2017_GUIDE.md) · [Demo guide](docs/DEMO_GUIDE.md) · [Test results](docs/TEST_RESULTS.md) · [Security](SECURITY.md) · [Changelog](CHANGELOG.md)
