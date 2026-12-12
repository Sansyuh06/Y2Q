import pytest
from y2q.hndl.recover import parse_bitstring_pair, recover_candidate_scalar


def test_recover_candidate_from_known_peak_structure():
    """Correct k extracted from synthetic counts generated with known peak structure."""
    true_k = 19
    modulus = 32
    counts = {}

    # Generate synthetic peaks satisfying b = (true_k * a) % 32 for all 32 values of a
    for val_a in range(32):
        val_b = (true_k * val_a) % modulus
        # format 'cb ca' (5 bits each)
        bitstr = f"{val_b:05b} {val_a:05b}"
        counts[bitstr] = 128  # 32 * 128 = 4096 shots

    res = recover_candidate_scalar(counts, modulus=modulus)
    assert res.status == "RECOVERED"
    assert res.candidate_k == true_k
    # All 16 odd (coprime) values of a yield true_k: 16 * 128 = 2048 shots (50% of total)
    assert res.top_candidate_shots == 2048
    assert res.fraction == 0.50


def test_recover_candidate_returns_not_recovered_for_flat_distribution():
    """NOT_RECOVERED returned for flat/uniform distribution over all 1024 bitstrings."""
    modulus = 32
    flat_counts = {}

    # Uniform distribution across all 1024 possible 10-bit states (b, a)
    for b in range(32):
        for a in range(32):
            bitstr = f"{b:05b} {a:05b}"
            flat_counts[bitstr] = 4  # 1024 * 4 = 4096 shots

    # In a uniform distribution, the coprime samples are evenly spread across all 32 candidate scalars
    # (each scalar gets 1/32 of coprime shots, i.e., 2048 / 32 = 64 shots, or fraction 64/4096 = 0.0156)
    # This is well below the threshold fraction of 0.10.
    res = recover_candidate_scalar(flat_counts, modulus=modulus)
    assert res.status == "NOT_RECOVERED"
    assert res.candidate_k is None
    assert "below threshold" in (res.reason or "")


def test_parse_bitstring_pair_formats_and_errors():
    # Space-separated 'cb ca' -> returns (a, b)
    assert parse_bitstring_pair("00101 00011") == (3, 5)
    # Continuous 10-bit string: top 5 bits b, bottom 5 bits a
    assert parse_bitstring_pair("0010100011") == (3, 5)

    with pytest.raises(ValueError, match="too short"):
        parse_bitstring_pair("0101")

    with pytest.raises(ValueError, match="Unexpected bitstring format"):
        parse_bitstring_pair("00101 00011 00001")


def test_recover_candidate_empty_and_non_coprime_counts():
    empty_res = recover_candidate_scalar({})
    assert empty_res.status == "NOT_RECOVERED"
    assert empty_res.candidate_k is None
    assert empty_res.total_shots == 0

    # All even values of 'a' have gcd(a, 32) > 1
    non_coprime_counts = {
        f"{(7 * a) % 32:05b} {a:05b}": 100
        for a in range(0, 32, 2)
    }
    res = recover_candidate_scalar(non_coprime_counts)
    assert res.status == "NOT_RECOVERED"
    assert res.candidate_k is None
    assert "No coprime peaks" in (res.reason or "")


def test_recover_candidate_ignores_malformed_bitstrings_and_respects_threshold():
    true_k = 11
    counts = {
        "bad": 500,  # malformed bitstring skipped gracefully
        f"{(true_k * 3) % 32:05b}{3:05b}": 300,
        f"{(true_k * 5) % 32:05b}{5:05b}": 200,
    }
    # 500 / 1000 = 0.50 >= 0.40 -> recovered
    res_ok = recover_candidate_scalar(counts, threshold_fraction=0.40)
    assert res_ok.status == "RECOVERED"
    assert res_ok.candidate_k == true_k

    # 500 / 1000 = 0.50 < 0.60 -> not recovered
    res_low = recover_candidate_scalar(counts, threshold_fraction=0.60)
    assert res_low.status == "NOT_RECOVERED"
    assert res_low.candidate_k is None
