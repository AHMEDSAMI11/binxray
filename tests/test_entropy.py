"""Tests for binxray.core.entropy."""

import random

from binxray.core.entropy import entropy_label, shannon_entropy


def test_empty_and_zero_data():
    assert shannon_entropy(b"") == 0.0
    assert shannon_entropy(b"\x00" * 1000) == 0.0


def test_uniform_distribution_is_max_entropy():
    data = bytes(range(256)) * 4
    assert shannon_entropy(data) >= 7.99


def test_random_bytes_are_high_entropy():
    rng = random.Random(1234)
    data = bytes(rng.randrange(256) for _ in range(4096))
    assert 7.5 <= shannon_entropy(data) <= 8.0


def test_low_entropy_text():
    data = b"A" * 500 + b"B" * 500
    assert 0 < shannon_entropy(data) <= 1.1


def test_entropy_labels():
    assert "Low" in entropy_label(1.0)
    assert "Normal" in entropy_label(5.0)
    assert "Elevated" in entropy_label(6.5)
    assert "High" in entropy_label(7.2)
    assert "Very high" in entropy_label(7.9)
