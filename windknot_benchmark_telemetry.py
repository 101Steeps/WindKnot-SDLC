"""Normalize native Ollama response telemetry."""
from windknot_benchmark_metrics import tokens_per_second

def extract_telemetry(response):
    if type(response) is not dict:
        return None

    def get_valid_int(val):
        return val if type(val) is int and val >= 0 else None

    prompt_eval_count = get_valid_int(response.get("prompt_eval_count"))
    eval_count = get_valid_int(response.get("eval_count"))
    prompt_eval_duration = get_valid_int(response.get("prompt_eval_duration"))
    eval_duration = get_valid_int(response.get("eval_duration"))
    load_duration = get_valid_int(response.get("load_duration"))
    total_duration = get_valid_int(response.get("total_duration"))

    prompt_tokens_per_second = tokens_per_second(
        prompt_eval_count, prompt_eval_duration
    )
    generation_tokens_per_second = tokens_per_second(
        eval_count, eval_duration
    )

    # Validation logic: Reject if total_duration is shorter than the sum of valid components
    if total_duration is not None:
        sum_durations = 0
        if prompt_eval_duration is not None:
            sum_durations += prompt_eval_duration
        if eval_duration is not None:
            sum_durations += eval_duration
        
        if total_duration < sum_durations:
            return None

    load_seconds = None
    if load_duration is not None:
        load_seconds = load_duration / 1000000000

    total_seconds = None
    if total_duration is not None:
        total_seconds = total_duration / 1000000000

    return {
        "prompt_eval_count": prompt_eval_count,
        "eval_count": eval_count,
        "prompt_eval_duration": prompt_eval_duration,
        "eval_duration": eval_duration,
        "load_duration": load_duration,
        "total_duration": total_duration,
        "prompt_tokens_per_second": prompt_tokens_per_second,
        "generation_tokens_per_second": generation_tokens_per_second,
        "load_seconds": load_seconds,
        "total_seconds": total_seconds,
    }
