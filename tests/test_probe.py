import io
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from y2q.probe import (
    build_s_client_args,
    check_native_mlkem_support,
    execute_probe,
    get_openssl_version,
)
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


def test_get_openssl_version_parses_standard_output():
    fake_proc = SimpleNamespace(stdout="OpenSSL 3.5.7 12 Aug 2025\n")
    with patch("y2q.probe.subprocess.run", return_value=fake_proc):
        assert get_openssl_version("openssl") == "OpenSSL 3.5.7"


def test_get_openssl_version_handles_empty_and_exception():
    fake_empty = SimpleNamespace(stdout="   \n")
    with patch("y2q.probe.subprocess.run", return_value=fake_empty):
        assert get_openssl_version("openssl") == "OpenSSL (unknown version)"

    with patch("y2q.probe.subprocess.run", side_effect=OSError("spawn failed")):
        res = get_openssl_version("openssl")
        assert res.startswith("OpenSSL error:")


def test_check_native_mlkem_support_detection():
    with patch("y2q.probe.subprocess.run", return_value=SimpleNamespace(stdout="  X25519MLKEM768\n")):
        assert check_native_mlkem_support("openssl") is True

    with patch("y2q.probe.subprocess.run", return_value=SimpleNamespace(stdout="  X25519\n  P-256\n")):
        assert check_native_mlkem_support("openssl") is False

    with patch("y2q.probe.subprocess.run", side_effect=RuntimeError("timeout")):
        assert check_native_mlkem_support("openssl") is False


class _FakePopen:
    def __init__(self, stdout_text: str, stderr_text: str, returncode: int = 0):
        self.stdout = io.StringIO(stdout_text)
        self.stderr = io.StringIO(stderr_text)
        self.returncode = returncode

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        return self.returncode

    def kill(self):
        pass


def test_execute_probe_normal_completion():
    target = validate_target("example.com")
    fake_proc = _FakePopen(
        stdout_text="CONNECTED(00000003)\nProtocol  : TLSv1.3\n",
        stderr_text="",
        returncode=0,
    )
    with patch("y2q.probe.subprocess.Popen", return_value=fake_proc):
        res = execute_probe("openssl", target, "default", connect_timeout=1.0, total_timeout=2.0)

    assert res.is_timeout is False
    assert res.exit_code == 0
    assert "Protocol  : TLSv1.3" in res.stdout


def test_execute_probe_spawn_error_returns_failure_result():
    target = validate_target("example.com")
    with patch("y2q.probe.subprocess.Popen", side_effect=FileNotFoundError("no binary")):
        res = execute_probe("openssl", target, "default")

    assert res.is_timeout is False
    assert res.exit_code == 1
    assert "no binary" in res.stderr
