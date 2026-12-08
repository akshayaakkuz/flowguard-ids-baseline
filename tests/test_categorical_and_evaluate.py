import random, unittest
from flowguard.evaluate import evaluate
from flowguard.generate_data import generate_row
from flowguard.model import MadAnomalyDetector
from flowguard.train import CATEGORICAL, FEATURES
def synthetic(seed, rows, anomaly_rate=0.08):
    rng = random.Random(seed)
    return [generate_row(rng, rng.random() < anomaly_rate) for _ in range(rows)]
def fitted(rows):
    return MadAnomalyDetector().fit([row for row in rows if row["label"] == "benign"], FEATURES, CATEGORICAL)
class CategoricalFeatureTests(unittest.TestCase):
    def test_common_benign_port_is_not_flagged(self):
        # Regression: dst_port used to be scored as a magnitude, so every HTTPS (443) flow was flagged.
        train = synthetic(1, 600)
        detector = fitted(train)
        https = [row for row in train if row["label"] == "benign" and row["dst_port"] == 443]
        self.assertTrue(https)
        self.assertFalse(any(detector.score(row)["anomalous"] for row in https))
    def test_unseen_port_is_flagged_and_explained(self):
        detector = fitted(synthetic(1, 600))
        row = {"duration_s": 5, "bytes_sent": 4000, "bytes_received": 8000, "packets": 40, "dst_port": 31337, "failed_logins": 0}
        result = detector.score(row)
        self.assertTrue(result["anomalous"]); self.assertEqual(result["top_features"][0][0], "dst_port")
    def test_port_types_compare_equal(self):
        detector = MadAnomalyDetector().fit([{"dst_port": 443}] * 5, ["dst_port"], ["dst_port"])
        for value in (443, 443.0, "443", " 443 "):
            self.assertFalse(detector.score({"dst_port": value})["anomalous"])
    def test_rare_training_value_is_not_learned_as_normal(self):
        rows = [{"dst_port": 443}] * 199 + [{"dst_port": 4444}]
        detector = MadAnomalyDetector().fit(rows, ["dst_port"], ["dst_port"])
        self.assertTrue(detector.score({"dst_port": 4444})["anomalous"])
    def test_unknown_categorical_feature_is_rejected(self):
        with self.assertRaises(ValueError):
            MadAnomalyDetector().fit([{"packets": 1}], ["packets"], ["dst_port"])
    def test_round_trip_and_legacy_model(self):
        detector = fitted(synthetic(1, 600))
        clone = MadAnomalyDetector.from_dict(detector.to_dict())
        row = synthetic(2, 1)[0]
        self.assertEqual(clone.score(row), detector.score(row))
        legacy = MadAnomalyDetector.from_dict({"threshold": 4.0, "stats": {"packets": {"median": 10.0, "mad": 2.0}}})
        self.assertEqual(legacy.categories, {})
        self.assertFalse(legacy.score({"packets": 11})["anomalous"])
class EvaluateTests(unittest.TestCase):
    def test_counts_and_rates_on_known_rows(self):
        detector = MadAnomalyDetector().fit([{"packets": value} for value in (10, 11, 12, 13, 14)], ["packets"])
        rows = [{"packets": 12, "label": "benign"}, {"packets": 500, "label": "benign"}, {"packets": 900, "label": "scan"}, {"packets": 12, "label": "scan"}]
        report = evaluate(detector, rows)
        self.assertEqual((report["tp"], report["fp"], report["tn"], report["fn"]), (1, 1, 1, 1))
        self.assertEqual((report["precision"], report["recall"], report["f1"], report["false_positive_rate"]), (0.5, 0.5, 0.5, 0.5))
        self.assertEqual(report["per_class"]["scan"], {"flows": 2, "flagged": 1, "flagged_rate": 0.5})
    def test_empty_denominators_are_none(self):
        detector = MadAnomalyDetector().fit([{"packets": 10}], ["packets"])
        report = evaluate(detector, [{"packets": 10, "label": "benign"}])
        self.assertIsNone(report["recall"]); self.assertIsNone(report["precision"])
        with self.assertRaises(ValueError): evaluate(detector, [])
    def test_held_out_synthetic_false_positive_rate_is_low(self):
        report = evaluate(fitted(synthetic(1, 2000)), synthetic(2, 2000))
        self.assertLess(report["false_positive_rate"], 0.02); self.assertGreater(report["recall"], 0.95)
if __name__ == "__main__": unittest.main()
