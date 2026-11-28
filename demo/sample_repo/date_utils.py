"""Date utility module with intentional formatting bug for demo."""

def format_due_date(year: int, month: int, day: int) -> str:
    """Format year, month, and day into ISO-8601 YYYY-MM-DD string.
    BUG: Missing zero-padding for single-digit months and days.
    """
    return f"{year}-{month}-{day}"
