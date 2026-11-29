def next_action(phase, status, execution):
    if phase is None and status is None and execution is None:
        return "implement"
    
    if status != "static_candidate":
        return "blocked"
    
    if phase == "implementation" and execution == "pending":
        return "author_tests"
    
    if (phase == "tests" or phase == "repair") and execution == "pending":
        return "validate"
    
    if phase == "tests" and execution == "executable_fail":
        return "repair"
    
    if (phase == "tests" or phase == "repair") and execution == "executable_pass":
        return "complete"
    
    return "blocked"

