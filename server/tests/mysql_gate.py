"""Required MySQL acceptance cannot pass with skipped or xfailed cases."""

import pytest


def pytest_sessionfinish(session):
    reporter = session.config.pluginmanager.get_plugin("terminalreporter")
    skipped = reporter.stats.get("skipped", []) + reporter.stats.get("xfailed", [])
    if skipped:
        reporter.write_sep("!", f"MySQL gate rejected {len(skipped)} skipped/xfail case(s)")
        session.exitstatus = pytest.ExitCode.TESTS_FAILED
