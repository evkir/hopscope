"""DVAA's image healthcheck polls the dashboard on :9000, which this lab never runs."""
import re
from pathlib import Path

COMPOSE = Path(__file__).resolve().parents[1] / "labs" / "dvaa-chain" / "compose.yml"
PORTS = {"orchestrator": 3130, "manager-tap": 3131, "dvaa-manager": 3131, "worker-sink": 3132}


def _services() -> dict[str, str]:
    body = COMPOSE.read_text().split("\nservices:\n", 1)[1].split("\nnetworks:\n", 1)[0]
    parts = re.split(r"^  ([a-z][a-z-]*):\n", body, flags=re.M)[1:]
    return dict(zip(parts[::2], parts[1::2], strict=True))


def test_every_service_overrides_the_image_healthcheck() -> None:
    services = _services()
    assert set(services) == set(PORTS)
    for name, block in services.items():
        assert "    healthcheck:\n" in block, name
        assert f"connect({PORTS[name]}, '127.0.0.1')" in block, name


def test_no_healthcheck_polls_the_dashboard() -> None:
    assert "9000" not in COMPOSE.read_text()
