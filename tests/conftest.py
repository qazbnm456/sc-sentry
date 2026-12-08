"""Fixtures shared by the test files."""

from __future__ import annotations

from collections.abc import Iterator

import pytest


@pytest.fixture
def isolated_dspy(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """For a test that configures rlm-harness for real; dspy's globals are put back as they were
    before it.

    `configure_once` runs once per process, so its flag and the cap it records are reset first.
    rlm-harness's `configure` sets dspy's `lm`, `adapter` and `disable_history` globally, and those
    are put back afterwards, with dspy's cache off, as `configure_once` leaves it unless `--cache`
    is given. rlm-harness's own record of the last configuration stays, and every test that reads it
    configures first.
    """
    import dspy

    from sc_sentry import audit

    monkeypatch.setattr(audit, "_CONFIGURED", False)
    monkeypatch.setattr(audit, "_MAX_TOKENS", None)
    saved = {name: getattr(dspy.settings, name) for name in ("lm", "adapter", "disable_history")}
    try:
        yield
    finally:
        dspy.settings.configure(**saved)
        dspy.configure_cache(enable_disk_cache=False, enable_memory_cache=False)
