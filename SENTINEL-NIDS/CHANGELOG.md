# Changelog

## 4.1.0 - Local training dataset integration

- Retrained the bundled statistical model on the newly supplied CICIDS2017.zip; numeric parameters and evaluation reproduce v4.0.0 exactly.
- Added automatic training-source discovery for the new archive name, legacy archive name, and extracted CSVs in both supported dataset directories.
- Resolve administrator-entered relative training paths against the project root. No dataset access is required for normal detection.
- Exclude all local dataset files from Git; supply separate local and lightweight GitHub-ready distributions.
- Extend regression tests to cover automatic source selection, explicit paths, and prevention of archive/CSV double counting.

## 4.0.0 - General-purpose NIDS

- Replaced dataset-centered operational analysis with independent unlabeled CSV/TXT and manual flow inference.
- Added a pure-Java Gaussian Naive Bayes trainer, streaming CIC training adapter, held-out threshold selection and evaluation, saved model parameters and adjustable sensitivity.
- Bundled an actual model trained on the full eight-file supplied archive, plus independent synthetic operational sample logs.
- Added role-protected model training and threshold configuration, persisted incident reports, filtering, export and handoff to existing SOC workflows.
- Preserved authentication, multiple roles/accounts, audit, human adjudication and reliability. Old v3 dataset-specific heuristic utilities moved to test-only code to retain regressions.
- Updated build scripts, Maven test lifecycle and GitHub workflow for version 4.0.0. Added NidsWorkflowTest.
