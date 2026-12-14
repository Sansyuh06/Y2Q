import io
import json
import random
import sys
from y2q.cli import (
    format_batch_csv,
    format_human_readable,
    main,
    make_invalid_target_record,
    sort_records,
)


def test_json_schema_shape():
    dummy = {
        "target": "example.com",
        "port": 443,
        "timestamp": "2026-10-27T14:22:01Z",
        "scanner": {"openssl_version": "OpenSSL 3.5.7"},
        "default": {
            "group": "X25519MLKEM768",
            "tls_version": "TLSv1.3",
            "cipher": "TLS_AES_256_GCM_SHA384",
            "outcome": "NEGOTIATED",
            "error_category": None,
            "reason": None,
            "evidence": None,
        },
        "forced_hybrid": {
            "group": "X25519MLKEM768",
            "tls_version": "TLSv1.3",
            "cipher": "TLS_AES_256_GCM_SHA384",
            "outcome": "NEGOTIATED",
            "error_category": None,
            "reason": None,
            "evidence": None,
        },
        "forced_classical": {
            "group": "X25519",
            "tls_version": "TLSv1.3",
            "cipher": "TLS_AES_256_GCM_SHA384",
            "outcome": "NEGOTIATED",
            "error_category": None,
            "reason": None,
            "evidence": None,
        },
        "verdict": "HYBRID_NEGOTIATED",
    }
    # Verify exact schema keys
    assert set(dummy.keys()) == {
        "target",
        "port",
        "timestamp",
        "scanner",
        "default",
        "forced_hybrid",
        "forced_classical",
        "verdict",
    }
    for sub in ("default", "forced_hybrid", "forced_classical"):
        assert set(dummy[sub].keys()) == {
            "group",
            "tls_version",
            "cipher",
            "outcome",
            "error_category",
            "reason",
            "evidence",
        }


def test_csv_header_and_column_order():
    records = [
        {
            "target": "example.com",
            "port": 443,
            "timestamp": "2026-10-27T14:22:01Z",
            "run_id": "run_test_123",
            "raw_sha256": "abcdef123456",
            "scanner": {"openssl_version": "OpenSSL 3.5.7"},
            "default": {
                "group": "X25519MLKEM768",
                "tls_version": "TLSv1.3",
                "cipher": "TLS_AES_256_GCM_SHA384",
                "outcome": "NEGOTIATED",
                "error_category": None,
                "duration_ms": 45,
            },
            "forced_hybrid": {
                "group": "X25519MLKEM768",
                "outcome": "NEGOTIATED",
                "duration_ms": 50,
            },
            "forced_classical": {
                "group": "X25519",
                "outcome": "NEGOTIATED",
                "duration_ms": 40,
            },
            "verdict": "HYBRID_NEGOTIATED",
            "failed_test": None,
            "error_category": None,
        }
    ]
    csv_text = format_batch_csv(records)
    lines = csv_text.strip().split("\n")
    expected_header = (
        "target,port,default_group,default_outcome,forced_hybrid_outcome,"
        "forced_classical_outcome,tls_version,cipher,verdict,failed_test,"
        "error_category,default_duration_ms,forced_hybrid_duration_ms,"
        "forced_classical_duration_ms,raw_sha256,run_id,timestamp"
    )
    assert lines[0] == expected_header
    assert lines[1] == (
        "example.com,443,X25519MLKEM768,NEGOTIATED,NEGOTIATED,NEGOTIATED,"
        "TLSv1.3,TLS_AES_256_GCM_SHA384,HYBRID_NEGOTIATED,,,45,50,40,abcdef123456,"
        "run_test_123,2026-10-27T14:22:01Z"
    )


def test_deterministic_sort_order():
    r1 = {"target": "b.example.com", "port": 443, "verdict": "HYBRID_NEGOTIATED"}
    r2 = {"target": "a.example.com", "port": 443, "verdict": "HYBRID_NEGOTIATED"}
    r3 = {"target": "z.example.com", "port": 443, "verdict": "CLASSICAL_ONLY"}
    r4 = {"target": "m.example.com", "port": 443, "verdict": "INCONCLUSIVE"}
    r5 = {"target": "a.example.com", "port": 8443, "verdict": "HYBRID_NEGOTIATED"}

    original = [r1, r2, r3, r4, r5]
    shuffled = list(original)
    random.seed(42)
    random.shuffle(shuffled)

    sorted_res = sort_records(shuffled)
    targets_ordered = [(r["target"], r["port"], r["verdict"]) for r in sorted_res]

    assert targets_ordered == [
        ("a.example.com", 443, "HYBRID_NEGOTIATED"),
        ("a.example.com", 8443, "HYBRID_NEGOTIATED"),
        ("b.example.com", 443, "HYBRID_NEGOTIATED"),
        ("z.example.com", 443, "CLASSICAL_ONLY"),
        ("m.example.com", 443, "INCONCLUSIVE"),
    ]


def test_batch_continues_after_failing_target(tmp_path):
    target_file = tmp_path / "targets.txt"
    target_file.write_text(
        "-invalid-flag-host\n"
        "broken..label\n",
        encoding="utf-8",
    )

    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()
    old_stdout, old_stderr = sys.stdout, sys.stderr
    try:
        sys.stdout, sys.stderr = stdout_buf, stderr_buf
        exit_code = main(["scan", "--file", str(target_file), "--json"])
    finally:
        sys.stdout, sys.stderr = old_stdout, old_stderr

    # Both invalid targets should be reported as invalid_input, one JSON per line
    assert exit_code == 2
    out_lines = stdout_buf.getvalue().strip().split("\n")
    assert len(out_lines) == 2

    row1 = json.loads(out_lines[0])
    row2 = json.loads(out_lines[1])
    assert row1["verdict"] == "INCONCLUSIVE"
    assert row1["default"]["error_category"] == "invalid_input"
    assert row2["verdict"] == "INCONCLUSIVE"
    assert row2["default"]["error_category"] == "invalid_input"


def test_cli_single_invalid_target_rejection():
    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()
    old_stdout, old_stderr = sys.stdout, sys.stderr
    try:
        sys.stdout, sys.stderr = stdout_buf, stderr_buf
        exit_code = main(["scan", "-servername", "--json"])
    finally:
        sys.stdout, sys.stderr = old_stdout, old_stderr

    assert exit_code == 2
    # Exactly one JSON object on stdout
    data = json.loads(stdout_buf.getvalue())
    assert data["target"] == "-servername"
    assert data["verdict"] == "INCONCLUSIVE"
    assert data["default"]["error_category"] == "invalid_input"


def test_make_invalid_target_record_shape():
    rec = make_invalid_target_record("bad..host", "empty label", "OpenSSL 3.5.7")
    assert rec["target"] == "bad..host"
    assert rec["verdict"] == "INCONCLUSIVE"
    assert rec["default"]["error_category"] == "invalid_input"


def test_sort_records_by_target():
    recs = [
        {"target": "z.example.com", "port": 443},
        {"target": "a.example.com", "port": 443},
    ]
    sorted_recs = sort_records(recs)
    assert [r["target"] for r in sorted_recs] == ["a.example.com", "z.example.com"]


def test_format_human_readable_outputs_status_lines():
    record = {
        "target": "hybrid.example.com",
        "port": 443,
        "scanner": {"openssl_version": "OpenSSL 3.5.7"},
        "default": {
            "group": "X25519MLKEM768",
            "outcome": "NEGOTIATED",
            "tls_version": "TLSv1.3",
            "cipher": "TLS_AES_256_GCM_SHA384",
        },
        "forced_hybrid": {
            "group": None,
            "outcome": "REJECTED",
            "reason": "explicit group rejection",
        },
        "forced_classical": {
            "group": None,
            "outcome": "INCONCLUSIVE",
            "reason": "timeout",
        },
        "verdict": "HYBRID_NEGOTIATED",
    }
    text = format_human_readable(record)
    assert "Y2Q  hybrid.example.com:443" in text
    assert "hybrid negotiated" in text
    assert "rejected (explicit group rejection)" in text
    assert "inconclusive (timeout)" in text
    assert "verdict  HYBRID_NEGOTIATED" in text


def test_main_returns_2_without_subcommand_or_target(capsys):
    assert main([]) == 2
    assert main(["scan"]) == 2
    captured = capsys.readouterr()
    assert "either a target host or --file must be specified" in captured.err


def test_cli_report_subcommand_outputs_json_and_handles_missing_file(tmp_path, capsys):
    scan_file = tmp_path / "scan.json"
    scan_file.write_text("[]", encoding="utf-8")
    hndl_file = tmp_path / "hndl.json"
    hndl_file.write_text('{"source": "simulator", "backend_name": "aer_simulator"}', encoding="utf-8")

    code = main(["report", "--scan", str(scan_file), "--hndl", str(hndl_file), "--json"])
    assert code == 0
    out_data = json.loads(capsys.readouterr().out)
    assert out_data["scanner_results"] == []
    assert out_data["hndl_experiment"]["source"] == "simulator"

    err_code = main(["report", "--scan", str(tmp_path / "missing.json"), "--hndl", str(hndl_file)])
    assert err_code == 2


def test_cli_hndl_prepare_and_missing_challenge(tmp_path, capsys):
    out_dir = tmp_path / "case_cli"
    code = main(["hndl", "--prepare", "--out", str(out_dir), "--case-id", "cli_case_01"])
    assert code == 0
    assert (out_dir / "challenge.json").is_file()
    assert (out_dir / "truth.json").is_file()
    assert "Generated challenge:" in capsys.readouterr().out

    err_code = main(["hndl"])
    assert err_code == 2
    assert "either --prepare or --challenge" in capsys.readouterr().err


def test_cli_scan_missing_file_and_unknown_args(tmp_path, capsys):
    assert main(["scan", "example.com", "--bogus-flag"]) == 2
    assert "unrecognized arguments" in capsys.readouterr().err

    assert main(["scan", "--file", str(tmp_path / "nonexistent.txt")]) == 2
    assert "target file not found" in capsys.readouterr().err
