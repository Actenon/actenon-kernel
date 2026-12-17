from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib


REPO_ROOT = Path(__file__).resolve().parents[2]


def test_locked_dependencies_do_not_pin_orjson() -> None:
    lock = (REPO_ROOT / "uv.lock").read_text(encoding="utf-8")
    assert 'name = "orjson"' not in lock


def test_langchain_extra_requires_python_with_safe_dependency_line() -> None:
    with (REPO_ROOT / "pyproject.toml").open("rb") as handle:
        project = tomllib.load(handle)
    dependencies = project["project"]["optional-dependencies"]["langchain"]
    assert dependencies == ["langchain-core>=1.9.5,<2; python_version >= '3.11'"]
