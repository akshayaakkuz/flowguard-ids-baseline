"""Evaluate a trained model on labeled flows: detection rate per class and false-positive rate."""
from __future__ import annotations
import argparse, csv, json
from pathlib import Path
from typing import Iterable, Mapping
from .model import MadAnomalyDetector
BENIGN = "benign"
def evaluate(detector: MadAnomalyDetector, rows: Iterable[Mapping[str, object]]) -> dict[str, object]:
    """Return confusion counts, precision/recall/F1, false-positive rate and per-class detection rates.

    Any label other than ``benign`` counts as an attack. Ratios with an empty
    denominator are reported as ``None`` rather than a misleading 0 or 1.
    """
    flagged: dict[str, int] = {}; totals: dict[str, int] = {}
    for row in rows:
        label = str(row["label"]); totals[label] = totals.get(label, 0) + 1
        if detector.score(row)["anomalous"]: flagged[label] = flagged.get(label, 0) + 1
    if not totals: raise ValueError("no rows to evaluate")
    fp = flagged.get(BENIGN, 0); tn = totals.get(BENIGN, 0) - fp
    tp = sum(count for label, count in flagged.items() if label != BENIGN)
    fn = sum(count for label, count in totals.items() if label != BENIGN) - tp
    ratio = lambda num, den: round(num / den, 4) if den else None
    precision, recall = ratio(tp, tp + fp), ratio(tp, tp + fn)
    return {"rows": sum(totals.values()), "threshold": detector.threshold, "tp": tp, "fp": fp, "tn": tn, "fn": fn,
            "precision": precision, "recall": recall, "f1": ratio(2 * tp, 2 * tp + fp + fn), "false_positive_rate": ratio(fp, fp + tn),
            "per_class": {label: {"flows": totals[label], "flagged": flagged.get(label, 0), "flagged_rate": ratio(flagged.get(label, 0), totals[label])} for label in sorted(totals)}}
def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", type=Path, required=True); parser.add_argument("--input", type=Path, required=True)
    args = parser.parse_args()
    detector = MadAnomalyDetector.from_dict(json.loads(args.model.read_text(encoding="utf-8")))
    with args.input.open(newline="", encoding="utf-8") as handle:
        print(json.dumps(evaluate(detector, csv.DictReader(handle)), indent=2))
if __name__ == "__main__": main()
