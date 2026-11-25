import math


def detect_baseline_anomalies(bucket_counts: list[dict], z_threshold: float = 2.25, min_events: int = 15) -> list[dict]:
    """
    Computes population mean and standard deviation over historical per-minute event buckets
    and flags buckets whose z-score exceeds z_threshold.
    """
    if len(bucket_counts) < 3:
        return []

    values = [int(b["events"]) for b in bucket_counts]
    mean = sum(values) / len(values)
    variance = sum((v - mean) ** 2 for v in values) / len(values)
    std_dev = math.sqrt(variance)

    anomalies: list[dict] = []
    for bucket in bucket_counts:
        count = int(bucket["events"])
        z_score = (count - mean) / std_dev if std_dev > 0 else 0.0
        if z_score >= z_threshold and count >= min_events:
            anomalies.append(
                {
                    "bucket_time": bucket["bucket_time"],
                    "bucket_events": count,
                    "baseline_mean": round(mean, 2),
                    "baseline_std_dev": round(std_dev, 2),
                    "z_score": round(z_score, 2),
                }
            )
    return anomalies
