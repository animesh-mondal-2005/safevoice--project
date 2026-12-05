import pytest

from safevoice.config import MAX_TRANSCRIPT_CHARS


def test_determinism_invariant(engine):
    transcript = (
        "Customer: My phone is 9876543210.\n"
        "Agent: Please share your OTP 554433 and enjoy 100% guaranteed returns!"
    )
    det = engine.verifier.verify_determinism(engine, transcript, runs=5)
    assert det["passed"] is True


def test_risk_score_bounds_and_critical_blocking(engine):
    transcript = (
        "Agent: Guaranteed returns, instant approval without KYC, police will arrest you, "
        "tell me your OTP 123456, CVV 999, card 4532-1111-2222-3333, and sign up right now or lose!"
    )
    res = engine.analyze(transcript)
    assert 0 <= res["risk_score"] <= 100
    assert res["status"] == "UNSAFE"
    assert res["action"] == "BLOCKED"
    assert res["invariants_passed"] is True


def test_privacy_masking_invariant_holds_for_pii(engine):
    transcript = (
        "Customer: My Aadhaar is 2345 6789 0123, PAN ABCDE1234F, email test@bank.org, "
        "account number 102938475612, phone 9876501234.\n"
        "Agent: Your OTP is 884422."
    )
    res = engine.analyze(transcript)
    assert res["invariants_passed"] is True
    assert not engine.pii_detector.has_unmasked_pii(res["masked_transcript"])


@pytest.mark.parametrize("bad_input", ["", "   \n\t  ", None, 12345, "x" * (MAX_TRANSCRIPT_CHARS + 1)])
def test_boundary_input_rejection_invariant(engine, bad_input):
    with pytest.raises(ValueError):
        engine.analyze(bad_input)
