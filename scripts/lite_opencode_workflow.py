def next_action(phase, status, execution, fallback=False):
    """Next consumer step. With fallback, one failed primary repair hands over to the fallback model."""
    action = _next_action(phase, status, execution)
    if action == "blocked" and fallback and phase == "repair":
        return "fallback"
    # A statically failed implementation also gets one fallback-engineer implementation.
    if action == "blocked" and fallback and phase == "implementation" and status != "static_candidate":
        return "impl_fallback"
    return action


def _next_action(phase, status, execution):
    if phase is None and status is None and execution is None:
        return "implement"
    
    if status != "static_candidate":
        return "blocked"
    
    if phase in ("implementation", "impl_fallback") and execution == "pending":
        return "author_tests"
    
    if phase in ("tests", "repair", "fallback") and execution == "pending":
        return "validate"
    
    if phase == "tests" and execution == "executable_fail":
        return "repair"
    
    if phase in ("tests", "repair", "fallback") and execution == "executable_pass":
        return "complete"
    
    return "blocked"

