# FlowGuard IDS Baseline

A compact, dependency-free baseline for detecting anomalous network flows. It is designed for teaching, reproducible experiments, and as a starting point for a real intrusion-detection pipeline.

## What it does

- Generates labeled synthetic network-flow data with benign, scan, exfiltration, and brute-force-like patterns.
- Fits robust per-feature statistics from benign training flows.
- Scores a new flow using a median absolute deviation (MAD) anomaly score.
- Emits a JSON decision with a score, threshold, and human-readable feature contributions.

## Quick start

Requires Python 3.10+ and no third-party packages.

```bash
python -m flowguard.generate_data --output data/flows.csv --rows 1000
python -m flowguard.train --input data/flows.csv --model model.json
python -m flowguard.score --model model.json --input data/flows.csv --limit 10
python -m flowguard.generate_data --output data/holdout.csv --rows 1000 --seed 7
python -m flowguard.evaluate --model model.json --input data/holdout.csv
python -m unittest discover -s tests -v
```

## Evaluation

`flowguard.evaluate` prints a JSON report for a labeled CSV: confusion counts, precision, recall, F1, false-positive rate, and the flagged rate per label.

On the quick-start data above (train on seed 42, evaluate on the seed 7 hold-out, threshold 4.0) the detector flags 82 of 82 attack flows and 0 of 918 benign flows. The synthetic attack classes are separable by construction, so this checks that the pipeline works; it says nothing about real traffic.

Earlier versions scored `dst_port` as a numeric magnitude, which on the same quick-start data flagged every benign HTTPS flow (235 of 938 benign flows). Ports are now treated as categorical; see Method.

## Data schema

`duration_s`, `bytes_sent`, `bytes_received`, `packets`, `dst_port`, `failed_logins`, `label`

The generator is deliberately synthetic: do not treat its detection quality as evidence of production performance.

## Responsible use

Use FlowGuard only on systems and traffic you are authorized to monitor. This repository is a defensive baseline, not a replacement for validation, privacy review, security operations processes, or human investigation.

## Method

For each numeric feature, FlowGuard learns the benign median and MAD. A flow's feature deviation is `abs(x - median) / (1.4826 * MAD)`. `dst_port` is categorical — a port number is an identifier, not a magnitude — so it is scored by novelty instead: ports seen in at least 1% of benign training flows contribute 0, rarer or unseen ports contribute a fixed novelty score (default `2 x threshold`). The flow score is the maximum feature contribution; a score at or above the configured threshold is flagged. This makes the baseline transparent and robust to isolated outliers, but it cannot model feature interactions or adapt to concept drift.

## License

MIT. See [LICENSE](LICENSE).
