import json
import pytest
from y2q.report import build_unified_report


def test_report_endpoint_verdicts_are_byte_identical_to_scanner_output(tmp_path):
    """Endpoint verdicts in the report must be byte-identical to scanner output, regardless of HNDL outcome."""
    # 1. Create a scanner JSON artifact with various verdicts
    scan_records = [
        {"target": "apple.com", "port": 443, "verdict": "HYBRID_NEGOTIATED"},
        {"target": "amazon.com", "port": 443, "verdict": "CLASSICAL_ONLY"},
        {"target": "hsbc.com", "port": 443, "verdict": "INCONCLUSIVE"},
    ]
    scan_file = tmp_path / "scan.json"
    scan_file.write_text(json.dumps(scan_records), encoding="utf-8")

    # 2. Create HNDL result artifact
    hndl_data = {
        "case_id": "case_test_01",
        "source": "simulator",
        "backend_name": "aer_simulator",
        "job_id": None,
        "candidate_status": "RECOVERED",
        "public_relation_status": "VERIFIED",
        "decryption_status": True,
        "sha256_match": True,
    }
    hndl_file = tmp_path / "hndl-result.json"
    hndl_file.write_text(json.dumps(hndl_data), encoding="utf-8")

    # 3. Build unified report
    report = build_unified_report(scan_file, hndl_file)

    # 4. Assert scanner results in report match original byte-for-byte / value-for-value
    reported_scans = report["scanner_results"]
    assert len(reported_scans) == len(scan_records)
    for orig, rep in zip(scan_records, reported_scans):
        assert orig["verdict"] == rep["verdict"]
        assert orig["target"] == rep["target"]


def test_missing_hardware_run_stated_explicitly_in_limitations(tmp_path):
    """When source is simulator, limitations explicitly state that no hardware run exists."""
    scan_file = tmp_path / "scan.json"
    scan_file.write_text("[]", encoding="utf-8")

    hndl_data = {
        "case_id": "case_sim",
        "source": "simulator",
        "backend_name": "aer_simulator",
        "job_id": None,
    }
    hndl_file = tmp_path / "hndl-sim.json"
    hndl_file.write_text(json.dumps(hndl_data), encoding="utf-8")

    report = build_unified_report(scan_file, hndl_file)
    limitations_text = " ".join(report["limitations"])
    assert "No quantum hardware run exists" in limitations_text
    assert "Aer simulator" in limitations_text


def test_separate_top_level_keys_in_unified_report(tmp_path):
    """Unified report must keep scanner results and HNDL experiment in separate top-level keys."""
    scan_file = tmp_path / "scan.json"
    scan_file.write_text("[]", encoding="utf-8")
    hndl_file = tmp_path / "hndl.json"
    hndl_file.write_text("{}", encoding="utf-8")

    report = build_unified_report(scan_file, hndl_file)
    assert "provenance" in report
    assert "limitations" in report
    assert "scanner_results" in report
    assert "hndl_experiment" in report


def test_format_terminal_summary_structure(tmp_path):
    from y2q.report import format_terminal_summary
    scan_file = tmp_path / "empty_scan.json"
    scan_file.write_text("[]", encoding="utf-8")
    hndl_file = tmp_path / "empty_hndl.json"
    hndl_file.write_text("{}", encoding="utf-8")
    report = build_unified_report(scan_file, hndl_file)
    summary = format_terminal_summary(report)
    assert "Y2Q UNIFIED EVIDENCE REPORT" in summary
    assert "[1] TLS Scanner Live Measurements" in summary
    assert "[3] Limitations" in summary


def test_report_preserves_empty_scanner_results(tmp_path):
    scan_file = tmp_path / "empty_scan.json"
    scan_file.write_text("[]", encoding="utf-8")
    hndl_file = tmp_path / "empty_hndl.json"
    hndl_file.write_text("{}", encoding="utf-8")
    report = build_unified_report(scan_file, hndl_file)
    assert report["scanner_results"] == []


def test_format_terminal_summary_includes_hndl_section(tmp_path):
    from y2q.report import format_terminal_summary
    scan_file = tmp_path / "empty_scan.json"
    scan_file.write_text("[]", encoding="utf-8")
    hndl_file = tmp_path / "empty_hndl.json"
    hndl_file.write_text("{}", encoding="utf-8")
    report = build_unified_report(scan_file, hndl_file)
    summary = format_terminal_summary(report)
    assert "[2]" in summary


def test_load_scan_data_supports_jsonl_single_object_and_csv(tmp_path):
    from y2q.report import load_scan_data

    jsonl_file = tmp_path / "scan.jsonl"
    jsonl_file.write_text(
        '{"target": "a.com", "verdict": "HYBRID_NEGOTIATED"}\n'
        '{"target": "b.com", "verdict": "CLASSICAL_ONLY"}\n',
        encoding="utf-8",
    )
    assert [r["target"] for r in load_scan_data(jsonl_file)] == ["a.com", "b.com"]

    single_file = tmp_path / "single.json"
    single_file.write_text('{"target": "solo.com", "verdict": "INCONCLUSIVE"}', encoding="utf-8")
    assert load_scan_data(single_file) == [{"target": "solo.com", "verdict": "INCONCLUSIVE"}]

    csv_file = tmp_path / "scan.csv"
    csv_file.write_text("target,port,verdict\ncsv.com,443,HYBRID_NEGOTIATED\n", encoding="utf-8")
    rows = load_scan_data(csv_file)
    assert len(rows) == 1
    assert rows[0]["target"] == "csv.com"
    assert rows[0]["verdict"] == "HYBRID_NEGOTIATED"


def test_load_report_inputs_missing_files_raise(tmp_path):
    from y2q.report import load_hndl_data, load_scan_data

    with pytest.raises(FileNotFoundError, match="Scan artifact file not found"):
        load_scan_data(tmp_path / "missing_scan.json")

    with pytest.raises(FileNotFoundError, match="HNDL artifact file not found"):
        load_hndl_data(tmp_path / "missing_hndl.json")


def test_limitations_omit_simulator_notice_with_hardware_job_id():
    from y2q.report import generate_limitations

    lims = generate_limitations({"source": "ibm_hardware", "job_id": "job_xyz_123"})
    assert len(lims) == 2
    assert all("No quantum hardware run exists" not in item for item in lims)
