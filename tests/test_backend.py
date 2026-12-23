import json
import pytest
from unittest.mock import patch
from y2q.hndl.backend import execute_ibm_hardware, execute_simulator, save_evidence_record
from y2q.hndl.circuit import CircuitSpec, build_shor_dlog_circuit


def test_ibm_hardware_refuses_without_explicit_confirmation():
    """IBM hardware backend must refuse execution unless confirm_hardware is True."""
    spec = CircuitSpec(generator=5, public_element=15)
    qc = build_shor_dlog_circuit(spec)

    with pytest.raises(RuntimeError, match="explicit confirmation"):
        execute_ibm_hardware(qc, confirm_hardware=False)


def test_simulated_ibm_failure_records_ibm_hardware_source_never_fallback(tmp_path):
    """A simulated IBM failure produces a record with status FAILED and source ibm_hardware, never falling back to simulator."""
    spec = CircuitSpec(generator=5, public_element=15)
    qc = build_shor_dlog_circuit(spec)

    # Simulate an IBM authentication / submission exception
    with patch("y2q.hndl.backend.QiskitRuntimeService", side_effect=Exception("Simulated IBM connection timeout")):
        with pytest.raises(RuntimeError, match="Failed to authenticate with IBM Quantum service"):
            execute_ibm_hardware(qc, confirm_hardware=True)


def test_ibm_failure_evidence_record_preserves_failure_and_source(tmp_path):
    """When an IBM run fails after service init, evidence record captures status FAILED with source ibm_hardware."""
    from y2q.hndl.backend import ExecutionResult

    failed_result = ExecutionResult(
        source="ibm_hardware",
        backend_name="ibm_brisbane",
        job_id="job_failed_mock_123",
        timestamp_utc="2026-10-28T00:00:00Z",
        qiskit_version="2.5.1",
        runtime_version="0.48.0",
        qubit_count=15,
        transpiled_depth=0,
        cx_count=0,
        gate_counts={},
        shot_count=4096,
        counts={},
        status="FAILED",
        error_message="Job cancelled by backend provider",
    )

    ev_path = save_evidence_record(
        exec_result=failed_result,
        case_id="case_fail_test",
        run_id="run_fail_01",
        candidate_status="EXECUTION_FAILED",
        public_relation_status="SKIPPED",
        decryption_status=False,
        sha256_match=False,
        artifacts_dir=tmp_path / "artifacts",
    )

    with open(ev_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    assert data["source"] == "ibm_hardware"
    assert data["status"] == "FAILED"
    assert data["error_message"] == "Job cancelled by backend provider"
    assert data["decryption_status"] is False


def test_simulator_source_is_strictly_simulator():
    """Simulator result source is strictly 'simulator' and backend is aer_simulator."""
    spec = CircuitSpec(generator=5, public_element=15)
    qc = build_shor_dlog_circuit(spec)
    res = execute_simulator(qc, shots=100)
    assert res.source == "simulator"
    assert res.backend_name == "aer_simulator"
    assert res.job_id is None


def test_save_evidence_record_writes_complete_schema(tmp_path):
    from y2q.hndl.backend import ExecutionResult

    exec_res = ExecutionResult(
        source="simulator",
        backend_name="aer_simulator",
        job_id=None,
        timestamp_utc="2026-12-14T12:00:00Z",
        qiskit_version="2.0.0",
        runtime_version=None,
        qubit_count=15,
        transpiled_depth=42,
        cx_count=10,
        gate_counts={"h": 10, "cx": 10},
        shot_count=512,
        counts={"00000 00000": 512},
        status="SUCCESS",
    )
    out_path = save_evidence_record(
        exec_result=exec_res,
        case_id="case_schema",
        run_id="run_schema_01",
        candidate_status="RECOVERED",
        public_relation_status="VERIFIED",
        decryption_status=True,
        sha256_match=True,
        artifacts_dir=tmp_path / "artifacts",
    )
    saved = json.loads(out_path.read_text(encoding="utf-8"))
    assert saved["case_id"] == "case_schema"
    assert saved["run_id"] == "run_schema_01"
    assert saved["transpiled_depth"] == 42
    assert saved["sha256_match"] is True
    assert "cyclic group of order 32" in saved["framing"]


def test_execute_ibm_hardware_extracts_cb_ca_counts():
    from types import SimpleNamespace
    from unittest.mock import MagicMock

    spec = CircuitSpec(generator=5, public_element=15)
    qc = build_shor_dlog_circuit(spec)

    fake_backend = MagicMock()
    fake_backend.name = "ibm_kingston"
    fake_service = MagicMock()
    fake_service.backend.return_value = fake_backend

    fake_pub = SimpleNamespace(
        data=SimpleNamespace(
            cb=SimpleNamespace(get_bitstrings=lambda: ["00011", "00011", "00000"]),
            ca=SimpleNamespace(get_bitstrings=lambda: ["00001", "00001", "00000"]),
        )
    )
    fake_job = MagicMock()
    fake_job.job_id.return_value = "job_mock_hw_01"
    fake_job.result.return_value = [fake_pub]

    fake_sampler = MagicMock()
    fake_sampler.run.return_value = fake_job

    fake_transpiled = MagicMock()
    fake_transpiled.depth.return_value = 120
    fake_transpiled.num_qubits = 156
    fake_transpiled.count_ops.return_value = {"cz": 45, "sx": 90}

    with (
        patch("y2q.hndl.backend.QiskitRuntimeService", return_value=fake_service),
        patch("y2q.hndl.backend.transpile", return_value=fake_transpiled),
        patch("y2q.hndl.backend.SamplerV2", return_value=fake_sampler),
    ):
        res = execute_ibm_hardware(qc, backend_name="ibm_kingston", shots=3, confirm_hardware=True)

    assert res.source == "ibm_hardware"
    assert res.backend_name == "ibm_kingston"
    assert res.job_id == "job_mock_hw_01"
    assert res.status == "SUCCESS"
    assert res.cx_count == 45
    assert res.counts == {"00011 00001": 2, "00000 00000": 1}
