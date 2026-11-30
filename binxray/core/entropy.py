"""Shannon entropy helpers."""

import math


def shannon_entropy(data):
    """Return the Shannon entropy of *data* in bits/byte (0.0 - 8.0)."""
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    size = len(data)
    entropy = 0.0
    for count in counts:
        if count == 0:
            continue
        prob = count / size
        entropy -= prob * _log2(prob)
    return round(entropy, 4)


def _log2(value):
    return math.log2(value)


def file_entropy(data):
    """Entropy of the whole file, rounded for display."""
    return shannon_entropy(data)


def entropy_label(value):
    """Human friendly label for an entropy value."""
    if value < 4.0:
        return "Low (plain data)"
    if value < 6.0:
        return "Normal (typical code)"
    if value < 7.0:
        return "Elevated"
    if value < 7.5:
        return "High (maybe compressed)"
    return "Very high (packed/encrypted likely)"
