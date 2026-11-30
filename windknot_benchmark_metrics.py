"""Metrics for local-model benchmark observations."""


def tokens_per_second(token_count, duration_ns):
    if type(token_count) is int and token_count >= 0 and type(duration_ns) is int and duration_ns > 0:
        return (token_count * 1_000_000_000) / duration_ns
    return None
