from kra_pin_service import KraPinResult, _interpret_pin_response


def test_active_pin_response_is_verified():
    result = _interpret_pin_response({"PINDATA": {"StatusOfPIN": "Active"}})
    assert result == KraPinResult("verified", "KRA confirmed that this PIN is active.")


def test_unknown_pin_response_requires_manual_review():
    result = _interpret_pin_response({"Status": "OK", "Message": "Success"})
    assert result.status == "pending_review"


def test_non_active_pin_is_not_verified():
    result = _interpret_pin_response({"PINDATA": {"StatusOfPIN": "Cancelled"}})
    assert result.status == "invalid"
