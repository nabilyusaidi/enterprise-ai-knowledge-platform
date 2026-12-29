"""Checks the settings of the embedding server without starting it."""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]
COMPOSE_FILE = ROOT / "deploy" / "platform" / "compose.yaml"


def service_lines(name: str) -> list[str]:
    """Return the settings of one service, without its comments."""
    text = COMPOSE_FILE.read_text(encoding="utf-8")
    block = re.search(rf"^  {name}:\n((?:    .*\n|\n)+)", text, re.MULTILINE)
    assert block is not None, f"no service {name}"
    lines = (line.strip() for line in block[1].splitlines())
    return [line for line in lines if line and not line.startswith("#")]


@pytest.mark.parametrize(
    "line",
    [
        # CI and a plain "docker compose up" must not start it, because it needs a GPU.
        "profiles: [embeddings]",
        '- "127.0.0.1:${EMBEDDINGS_PORT:-8090}:80"',
        # Text that is too long must give an error. The server would cut it off silently.
        "- --auto-truncate=false",
        "- --max-batch-tokens=32768",
        "mem_limit: 4g",
        "memswap_limit: 6g",
        # Without a limit, a start that runs out of memory would repeat for ever.
        "restart: on-failure:3",
        "pids_limit: 512",
        "cap_drop: [ALL]",
        'security_opt: ["no-new-privileges:true"]',
        # Without these two, the model and the compiled GPU code are lost with the container.
        "- embedding-models:/data",
        "CUDA_CACHE_PATH: /data/cuda-cache",
    ],
)
def test_the_server_is_optional_private_limited_and_keeps_its_files(line: str) -> None:
    assert line in service_lines("embeddings")


def test_the_server_opens_one_port_only() -> None:
    lines = service_lines("embeddings")
    start = lines.index("ports:") + 1

    assert lines[start].startswith('- "127.0.0.1:')
    assert not lines[start + 1].startswith("-")


def test_the_image_and_the_model_have_a_fixed_version() -> None:
    settings = "\n".join(service_lines("embeddings"))

    assert re.search(r"^image: \S+:cuda-[\d.]+@sha256:[0-9a-f]{64}$", settings, re.MULTILINE)
    assert re.search(r"^- --model-id=\S+/\S+$", settings, re.MULTILINE)
    assert re.search(r"^- --revision=[0-9a-f]{40}$", settings, re.MULTILINE)


def test_the_guide_names_the_model_and_port_that_are_used() -> None:
    guide = (ROOT / "docs" / "setup" / "embeddings.md").read_text(encoding="utf-8")
    settings = "\n".join(service_lines("embeddings"))
    model = re.search(r"--model-id=(\S+)", settings)
    port = re.search(r"EMBEDDINGS_PORT:-(\d+)", settings)
    assert model is not None
    assert port is not None

    assert model[1] in guide
    assert set(re.findall(r"127\.0\.0\.1:(\d+)", guide)) == {port[1]}
