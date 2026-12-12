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


def test_challenge_json_excludes_private_scalars_and_plaintext(tmp_path):
    custom_msg = b"custom-synthetic-payload-for-z32"
    challenge_path, _ = generate_case(
        output_dir=tmp_path / "case_isolated",
        private_scalar_a=11,
        private_scalar_b=19,
        message=custom_msg,
    )
    raw_text = challenge_path.read_text(encoding="utf-8")
    challenge = json.loads(raw_text)

    for forbidden_key in ("alice_private", "bob_private", "shared_element", "plaintext_hex", "plaintext_utf8"):
        assert forbidden_key not in challenge
    assert custom_msg.decode("utf-8") not in raw_text
    assert challenge["case_id"].startswith("case_")
