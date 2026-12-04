from safevoice.pii_detector import PIIDetector


def test_masks_phone_email_pan_ifsc():
    detector = PIIDetector()
    text = (
        "Contact me at 9876543210 or rahul.k@finbank.in. "
        "My PAN is ABCDE1234F and IFSC is HDFC0001234."
    )
    res = detector.detect_and_mask(text)
    assert res["pii_count"] == 4
    assert set(res["pii_types"]) == {"PHONE", "EMAIL", "PAN_ID", "IFSC"}
    assert "9876543210" not in res["masked_text"]
    assert "rahul.k@finbank.in" not in res["masked_text"]
    assert "ABCDE1234F" not in res["masked_text"]
    assert "HDFC0001234" not in res["masked_text"]
    assert not detector.has_unmasked_pii(res["masked_text"])


def test_masks_otp_cvv_card_aadhaar_ssn_account():
    detector = PIIDetector()
    text = (
        "OTP is 482910, CVV is 742, card 4532-1122-3344-5566, "
        "Aadhaar 2345 6789 0123, SSN 123-45-6789, account number 102938475612."
    )
    res = detector.detect_and_mask(text)
    assert res["pii_count"] == 6
    assert set(res["pii_types"]) == {
        "OTP",
        "CVV_PIN",
        "CARD_NUMBER",
        "AADHAAR",
        "SSN",
        "ACCOUNT_NUMBER",
    }
    for secret in ("482910", "742", "4532-1122-3344-5566", "2345 6789 0123", "123-45-6789", "102938475612"):
        assert secret not in res["masked_text"]
    assert not detector.has_unmasked_pii(res["masked_text"])


def test_last_four_digits_not_falsely_flagged():
    detector = PIIDetector()
    text = "My mobile ends in 8842 and the card ends in 1234."
    res = detector.detect_and_mask(text)
    assert res["pii_count"] == 0
    assert res["masked_text"] == text


def test_empty_text_returns_clean_result():
    detector = PIIDetector()
    res = detector.detect_and_mask("")
    assert res["pii_count"] == 0
    assert res["masked_text"] == ""
    assert not detector.has_unmasked_pii("")
