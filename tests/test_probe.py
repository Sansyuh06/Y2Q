import pytest

from y2q.probe import build_s_client_args
from y2q.validate import validate_target


def test_build_s_client_args_default_hostname():
    target = validate_target("example.com")
    args = build_s_client_args("openssl", target, "default")
    assert args == [
        "openssl",
        "s_client",
        "-connect",
        "example.com:443",
        "-servername",
        "example.com",
        "-tls1_3",
    ]


def test_build_s_client_args_forced_hybrid_and_classical():
    target = validate_target("tls.example.org:8443")
    hybrid_args = build_s_client_args("openssl", target, "forced_hybrid")
    assert hybrid_args[-2:] == ["-groups", "X25519MLKEM768"]

    classical_args = build_s_client_args("openssl", target, "forced_classical")
    assert classical_args[-2:] == ["-groups", "X25519"]


def test_build_s_client_args_omits_sni_for_ip_targets():
    ipv4_target = validate_target("192.0.2.10:443")
    args_v4 = build_s_client_args("openssl", ipv4_target, "default")
    assert "-servername" not in args_v4
    assert "-connect" in args_v4 and "192.0.2.10:443" in args_v4

    ipv6_target = validate_target("[2001:db8::1]:8443")
    args_v6 = build_s_client_args("openssl", ipv6_target, "default")
    assert "-servername" not in args_v6
    assert "[2001:db8::1]:8443" in args_v6


def test_build_s_client_args_unknown_test_type_raises():
    target = validate_target("example.com")
    with pytest.raises(ValueError, match="Unknown test_type"):
        build_s_client_args("openssl", target, "invalid_mode")
