"""Explicit opt-in for the live ADK server suite."""
import os

import pytest


@pytest.fixture(autouse=True, scope="session")
def require_live_api():
    if os.getenv("RUN_LIVE_ADK") != "1":
        pytest.skip("Set RUN_LIVE_ADK=1 only for deliberate live checks")
