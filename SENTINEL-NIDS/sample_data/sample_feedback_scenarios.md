# Demo scenarios

See [the full demo guide](../docs/DEMO_GUIDE.md).

- ALT-0002: highest-priority MEDIUM at default thresholds. Two distinct analysts can submit conflicting or agreeing verdicts, followed by lead adjudication.
- ALT-0004: HIGH because severity 10 overrides a moderate score; the lead can resolve it directly.
- ALT-0003: LOW, automatically logged.
- Re-import the bundled sample: eight duplicate IDs are rejected.
- Import `mixed_alerts.csv`: malformed rows are rejected while valid unique records are added.
