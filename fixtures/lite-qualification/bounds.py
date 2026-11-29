"""Synthetic qualification baseline with intentionally defective bound handling."""


def parse_bound(value):
    if not value:
        return None
    if not isinstance(value, int) or value < 0:
        raise ValueError("invalid bound")
    return value


def select_values(values, lower=None, upper=None):
    lower = parse_bound(lower)
    upper = parse_bound(upper)
    if lower is not None and upper is not None and lower > upper:
        raise ValueError("reversed bounds")
    return [value for value in values
            if (lower is None or value >= lower)
            and (upper is None or value <= upper)]
