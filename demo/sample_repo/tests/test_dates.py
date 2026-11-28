from date_utils import format_due_date


def test_format_due_date_standard():
    assert format_due_date(2026, 11, 30) == "2026-11-30"


def test_format_due_date_padding():
    # Fails when missing zero-padding (e.g. returns '2026-5-3' instead of '2026-05-03')
    assert format_due_date(2026, 5, 3) == "2026-05-03"
