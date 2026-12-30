import math
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[1] / "lab"))
import endpoint_test  # noqa: E402
import run_delivery  # noqa: E402
import verify_lab  # noqa: E402


@pytest.mark.parametrize("values,share,want", [(list(range(1, 21)), 0.95, 19), (list(range(1, 21)), 0.5, 10), ([5], 0.95, 5)])
def test_percentile(values, share, want):
    assert run_delivery.percentile(values, share) == want


def test_two_missing_findings_of_twenty_cannot_pass():
    assert run_delivery.percentile([60.0] * 18 + [math.inf] * 2, 0.95) == math.inf


def test_only_whole_send_lines_are_relayed():
    assert endpoint_test.SEND.match('SEND ["a; rm -rf /"]') and endpoint_test.SEND.match('JOURNAL ["sshd", "x"]') and not endpoint_test.SEND.match("x SEND []") and not endpoint_test.SEND.match("SEND $(id)")


def test_memory_errors_are_told_apart_from_the_startup_line():
    startup = "[INFO ][o.o.n.Node] JVM arguments [-XX:+ExitOnOutOfMemoryError, -Dopensearch.breaker.limit=1]"
    real = ["[WARN ] CircuitBreakingException: [parent] Data too large, data for [x]", "java.lang.OutOfMemoryError: Java heap space", "[INFO ] breaker [parent] tripped"]
    assert verify_lab.memory_errors(startup) == [] and verify_lab.memory_errors("\n".join([startup, *real])) == real
