"""A small, inspectable MAD-based anomaly detector."""
from __future__ import annotations
from dataclasses import dataclass, asdict
from statistics import median
from typing import Iterable, Mapping
EPSILON = 1e-9
@dataclass
class FeatureStat:
    median: float
    mad: float
def _category(value: object) -> str:
    """Normalise a categorical value so 443, 443.0 and "443" compare equal."""
    try:
        number = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return str(value).strip()
    return str(int(number)) if number.is_integer() else str(number)
class MadAnomalyDetector:
    """Scores flows by their largest robust per-feature deviation.

    Numeric features use a median/MAD deviation. Categorical features (such as
    ``dst_port``, where 443 is not "further from normal" than 123) are scored by
    novelty instead: a value seen in at least ``min_category_fraction`` of the
    benign training flows contributes 0, anything rarer or unseen contributes
    ``novelty_score``.
    """
    def __init__(self, threshold: float = 4.0, novelty_score: float | None = None, min_category_fraction: float = 0.01) -> None:
        self.threshold = threshold
        self.novelty_score = 2 * threshold if novelty_score is None else novelty_score
        self.min_category_fraction = min_category_fraction
        self.stats: dict[str, FeatureStat] = {}
        self.categories: dict[str, list[str]] = {}
    def fit(self, rows: Iterable[Mapping[str, float]], features: list[str], categorical: Iterable[str] = ()) -> "MadAnomalyDetector":
        samples = list(rows)
        if not samples: raise ValueError("at least one benign flow is required")
        categorical = set(categorical)
        unknown = categorical - set(features)
        if unknown: raise ValueError(f"categorical features not in features: {sorted(unknown)}")
        self.stats, self.categories = {}, {}
        for feature in features:
            if feature in categorical:
                counts: dict[str, int] = {}
                for row in samples:
                    key = _category(row[feature]); counts[key] = counts.get(key, 0) + 1
                self.categories[feature] = sorted(key for key, count in counts.items() if count / len(samples) >= self.min_category_fraction)
                continue
            values = [float(row[feature]) for row in samples]
            centre = median(values)
            self.stats[feature] = FeatureStat(centre, max(median([abs(value-centre) for value in values]), EPSILON))
        return self
    def score(self, row: Mapping[str, float]) -> dict[str, object]:
        if not self.stats and not self.categories: raise RuntimeError("fit the detector before scoring")
        contributions = {feature: abs(float(row[feature])-stat.median)/(1.4826*stat.mad) for feature, stat in self.stats.items()}
        for feature, known in self.categories.items():
            contributions[feature] = 0.0 if _category(row[feature]) in known else self.novelty_score
        score = max(contributions.values())
        return {"score": round(score, 4), "threshold": self.threshold, "anomalous": score >= self.threshold, "top_features": sorted(contributions.items(), key=lambda item: item[1], reverse=True)[:3]}
    def to_dict(self) -> dict[str, object]:
        return {"threshold": self.threshold, "novelty_score": self.novelty_score, "min_category_fraction": self.min_category_fraction, "stats": {name: asdict(stat) for name, stat in self.stats.items()}, "categories": self.categories}
    @classmethod
    def from_dict(cls, payload: Mapping[str, object]) -> "MadAnomalyDetector":
        novelty = payload.get("novelty_score")
        detector = cls(float(payload["threshold"]), None if novelty is None else float(novelty), float(payload.get("min_category_fraction", 0.01))); stats = payload["stats"]
        categories = payload.get("categories", {})  # absent in models saved before categorical support
        if not isinstance(stats, dict) or not isinstance(categories, dict): raise ValueError("invalid model statistics")
        detector.stats = {name: FeatureStat(**values) for name, values in stats.items()}
        detector.categories = {name: [str(value) for value in values] for name, values in categories.items()}
        return detector
