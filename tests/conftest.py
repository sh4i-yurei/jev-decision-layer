"""Keep a timed-out mutant from leaving a core dump.

mutmut stops a long-running mutant with SIGXCPU. Limiting core output keeps
that stop from producing a dump while preserving its timeout verdict.
"""

import os
import resource


def pytest_configure(config):
    if not os.environ.get("MUTANT_UNDER_TEST"):
        return
    _soft, hard = resource.getrlimit(resource.RLIMIT_CORE)
    if hard != 0:
        resource.setrlimit(resource.RLIMIT_CORE, (1, hard))
