"""Pure numeric usage helpers for V4.1."""

import math
import statistics


def normalize_tokens(input_count=None, cached=None, output=None, reasoning=None, cache_write=None):
    """Normalize compatible provider counters, preserving missing or invalid values."""

    def is_valid(val):
        return type(val) is int and val >= 0

    # Sanitize all inputs
    s_input = input_count if is_valid(input_count) else None
    s_cached = cached if is_valid(cached) else None
    s_output = output if is_valid(output) else None
    s_reasoning = reasoning if is_valid(reasoning) else None
    s_cache_write = cache_write if is_valid(cache_write) else None

    # Bounds checks before derived calculations
    if s_input is not None and s_cached is not None and s_cached > s_input:
        s_cached = None
    if s_output is not None and s_reasoning is not None and s_reasoning > s_output:
        s_reasoning = None

    uncached_input = None
    gross_total = None

    # Uncached is derived only when both primary counters are valid
    if s_input is not None and s_cached is not None:
        uncached_input = s_input - s_cached
        if uncached_input < 0:
            uncached_input = None

    # Gross is derived only when both primary counters are known
    if s_input is not None and s_output is not None:
        gross_total = s_input + s_output

    return {
        "input": s_input,
        "cached_input": s_cached,
        "uncached_input": uncached_input,
        "output": s_output,
        "reasoning_output": s_reasoning,
        "cache_write_input": s_cache_write,
        "gross_total": gross_total
    }


def summarize_tokens(records):
    """Aggregate known numeric totals while carrying missingness."""
    keys = [
        "input", "cached_input", "uncached_input",
        "output", "reasoning_output", "cache_write_input", "gross_total"
    ]

    summary = {}

    # Convert to list once to support single-pass generators
    records_list = list(records)

    for key in keys:
        known_sum = 0
        known_records = 0
        missing_records = 0

        for rec in records_list:
            val = rec.get(key)
            if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
                known_sum += val
                known_records += 1
            else:
                missing_records += 1

        if known_records == 0:
            summary[key] = {"known_sum": None, "known_records": 0, "missing_records": missing_records}
        else:
            summary[key] = {"known_sum": known_sum, "known_records": known_records, "missing_records": missing_records}

    return summary


def forecast(values, *, missing=0):
    """Describe the observed complete values using the V4.1 cohort policy."""
    valid_samples = []
    invalid_count = 0

    for v in values:
        if isinstance(v, bool):
            invalid_count += 1
        elif isinstance(v, int) and v >= 0:
            valid_samples.append(v)
        else:
            # Treat non-integer or negative as missing/invalid context
            # Requirement: Count invalid samples including bool as additional missing
            invalid_count += 1

    total_missing = missing + invalid_count
    valid_samples.sort()
    n = len(valid_samples)

    if n < 5:
        status = "insufficient"
        median = None
        p90 = None
    elif 5 <= n <= 19:
        status = "provisional"
        median = statistics.median(valid_samples)
        p90 = None
    else:
        status = "descriptive"
        median = statistics.median(valid_samples)
        # Nearest-rank empirical p90
        idx = max(0, math.ceil(0.9 * n) - 1)
        p90 = valid_samples[idx]

    return {
        "sample_size": n,
        "missing": total_missing,
        "minimum": valid_samples[0] if n > 0 else None,
        "maximum": valid_samples[-1] if n > 0 else None,
        "median": median,
        "p90": p90,
        "status": status
    }


def interval_delta(start, end):
    """Subtract cumulative observations only within an ordered, continuous stream."""
    if not all(isinstance(item, dict) for item in (start, end)):
        return None
    source_id_start = start.get('source_id')
    source_id_end = end.get('source_id')
    if not isinstance(source_id_start, str) or not source_id_start or \
       not isinstance(source_id_end, str) or source_id_start != source_id_end:
        return None
    if type(start.get('epoch')) is not int or start['epoch'] < 0 or type(end.get('epoch')) is not int:
        return None
    if start['epoch'] != end['epoch']:
        return None
    first, last = start.get('sequence'), end.get('sequence')
    if type(first) is not int or type(last) is not int or not 0 <= first < last:
        return None
    left, right = start.get('tokens'), end.get('tokens')
    if not isinstance(left, dict) or not isinstance(right, dict):
        return None
    
    def validate_counter(val):
        if val is None:
            return None
        if isinstance(val, bool) or type(val) is not int or val < 0:
            return None
        return val

    keys = ('input', 'cached_input', 'output', 'reasoning_output', 'cache_write_input')
    values = [value for key in keys for value in (left.get(key), right.get(key))]
    if any(value is not None and type(value) is not int for value in values):
        return None
    if any(value is not None and value < 0 for value in values):
        return None

    for observation in (left, right):
        input_count, cached_input = observation.get('input'), observation.get('cached_input')
        output_count, reasoning_output = observation.get('output'), observation.get('reasoning_output')
        if input_count is not None and cached_input is not None and cached_input > input_count:
            return None
        if output_count is not None and reasoning_output is not None and reasoning_output > output_count:
            return None

    deltas = []
    for key in keys:
        a_raw, b_raw = left.get(key), right.get(key)
        a, b = validate_counter(a_raw), validate_counter(b_raw)
        
        if a_raw is not None and a is None:
            return None
        if b_raw is not None and b is None:
            return None
            
        if a is not None and b is not None:
            if b < a:
                return None
                
            deltas.append(b - a)
        else:
            deltas.append(None)
            
    return normalize_tokens(*deltas)
