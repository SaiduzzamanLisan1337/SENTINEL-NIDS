# CIC-IDS-2017: training resource only

The application does not need CIC-IDS-2017 to classify traffic. Its model is already trained; runtime input must be unlabeled and use normalized flow metrics. The full dataset is optional for administrator retraining and development evaluation, not an operational log source.

Official source: https://www.unb.ca/cic/datasets/ids-2017.html. The local release includes the newly supplied `CICIDS2017.zip` archive (eight CSV members) at `dataset/CICIDS2017/CICIDS2017.zip`. The lightweight GitHub release omits it; copy your archive to that location. Alternatively use `MachineLearningCSV.zip` in the same directory, extracted CSVs under `dataset/CICIDS2017/`, or CSVs directly under `dataset/`. The console prefers a known archive over extracted CSVs to avoid counting both copies.

## Interactive retraining

1. Build/run the project and log in as an administrator.
2. Select **17 Train/calibrate model (CIC-IDS-2017)**.
3. Press Enter to accept the automatically detected training source, or enter a compatible CSV, ZIP or directory path. Relative paths are resolved from the project root. Type `TRAIN` to confirm.
4. Read fit/calibration/test counts and metrics. The resulting parameters and threshold are written to `data/nids-model.properties`, and the training report to `data/model_reports/<model-id>.txt`. The old model remains in use on training failure before publication. No raw labeled flow is placed in SOC incident history.
5. Log out; an analyst uses option 6 → 1 or 2 to score generic flow logs or manual input using the persisted parameters.

## Reproducible standalone training

```bash
bash scripts/build-and-test.sh
java -Xmx512m -cp target/classes org.sentinelhitl.ModelTrainer \
  dataset/CICIDS2017/CICIDS2017.zip \
  src/main/resources/model/nids-model.properties \
  docs/FULL_DATASET_TRAINING.txt
bash scripts/build-and-test.sh
```

The release model was trained on the newly supplied archive with SHA-256 `51c868a526d3ad493ca0cdd6630d9cb608b6818c19a5bb883c017bf3ad48b666`. Training processed 2,827,761 usable rows and rejected 2,982. Reproduction uses identical inputs, feature transformation and deterministic feature-group split; the model identifier is intentionally new each run. Archive ordering is deterministic (member names sorted). Missing headers fail the training, invalid selected values are counted/skipped. `Flow Duration` must represent microseconds, `Flow Packets/s` packets/s, `Flow Bytes/s` bytes/s. Labels are converted to BENIGN/ATTACK; labels never enter the model feature vector. Unused feature columns are not validated for nonfinite values because they are not consumed. No IP or protocol fields are required from the training data.

## Methodology limits

The fit/calibration/test split is based on the raw three-feature triple, so equal triples never cross partitions. Exact duplicates are retained in a single partition and can affect class statistics. This is an in-dataset holdout, not a chronological, cross-network, or external validation. Threshold selection uses the calibration set, not the test set; it is not isotonic/Platt probability calibration. The test FPR and recall are reported in `FULL_DATASET_TRAINING.txt`. The model has modest detection power; do not rely on it to protect a real network. Independent operational logs have no labels, so a scan reports counts, not accuracy.
