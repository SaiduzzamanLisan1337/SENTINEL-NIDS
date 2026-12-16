# Verified test results - SENTINEL-NIDS 4.1.0

Environment: Linux, OpenJDK 21, `javac --release 17`. Rebuilt and ran all four Java suites with `bash scripts/build-and-test.sh`:

- SentinelSmokeTest: PASS (authentication/recovery, persistence, audit, SOC, legacy regression).
- ProposalWorkflowTest: PASS (multiple roles, authorization, adjudication and persistence).
- TrafficAnalysisTest: PASS (legacy v3 test-only regression; not the ML model's performance).
- NidsWorkflowTest: PASS (model roundtrip, generic input mappings, nonfinite input, training and split accounting, role restrictions, incident history, auto-discovery of archive and CSV folders, explicit path override and archive preference).

## Full new dataset training

`CICIDS2017.zip` contains eight CSVs. Standalone training processed 2,827,761 valid rows and rejected 2,982. All numeric parameters, the 0.274 threshold and the held-out confusion counts exactly reproduced v4.0.0; only the model UUID changed. See `FULL_DATASET_TRAINING.txt` for SHA-256, timings and metrics. The holdout is in-dataset, not external validation.

## Actual executable menu test

From the project root, created a new administrator, logged in, selected 17, pressed Enter to accept the automatically detected `dataset/CICIDS2017/CICIDS2017.zip`, and typed TRAIN. Output (abridged, without private temporary paths or credentials):

```text
Detected local training data: .../dataset/CICIDS2017/CICIDS2017.zip
files=8
valid=2827761
invalid=2982
threshold=0.274
test=TP=39153 FP=64699 FN=47077 TN=276824
Saved active model and report
Audit chain verification: SUCCESS
Scan complete: 8 valid | 0 invalid | 1 suspicious | 7 likely benign | 1 sent to SOC triage
Goodbye.
```

The saved runtime model matched the bundled numeric parameters exactly. The training report existed in the fresh temporary state directory. A separate standalone-JAR test in an empty directory with no dataset also produced 8 valid, 1 suspicious and 7 likely benign on the unlabeled synthetic example. No dataset is required at inference time.

Git ignore checks confirmed that raw training ZIPs, loose CSVs directly under dataset/, runtime state, and build outputs are excluded. The GitHub-ready release includes only the source, small fixtures, bundled trained parameters and documentation. The local package also includes the newly uploaded archive and precompiled JAR. No actual GitHub push was performed. Maven, native JDK 17, Windows and hosted CI were not independently tested in this environment.
