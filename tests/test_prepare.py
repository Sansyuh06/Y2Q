import json

from y2q.hndl.prepare import DEFAULT_SYNTHETIC_MESSAGE, generate_case
from y2q.hndl.toygroup import GENERATOR, GROUP_ORDER, scalar_mult


def test_generate_case_creates_valid_challenge_and_truth(tmp_path):
    case_dir = tmp_path / "case_custom"
    challenge_path, truth_path = generate_case(
        output_dir=case_dir,
        case_id="case_abc",
        private_scalar_a=7,
        private_scalar_b=13,
    )

    assert challenge_path.is_file()
    assert truth_path.is_file()

    challenge = json.loads(challenge_path.read_text(encoding="utf-8"))
    truth = json.loads(truth_path.read_text(encoding="utf-8"))

    assert challenge["case_id"] == "case_abc"
    assert challenge["group_order"] == GROUP_ORDER
    assert challenge["generator"] == GENERATOR
    assert challenge["alice_public"] == scalar_mult(7, GENERATOR)
    assert challenge["bob_public"] == scalar_mult(13, GENERATOR)
    assert truth["alice_private"] == 7
    assert truth["bob_private"] == 13
    assert truth["plaintext_hex"] == DEFAULT_SYNTHETIC_MESSAGE.hex()
