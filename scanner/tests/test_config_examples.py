from __future__ import annotations

from pathlib import Path

from config import load_config


def test_example_config_parses_without_errors() -> None:
    config, warnings = load_config(Path(__file__).resolve().parent.parent / "config.example.yaml")
    assert config.safety.authorized is False
    assert config.safety.lab_mode is False
    assert config.lab.host_overrides_file is None
    assert config.subdomain.sources == ["crtsh", "subfinder", "amass"]
    assert warnings == []


def test_demo_config_parses_without_errors() -> None:
    config, warnings = load_config(
        Path(__file__).resolve().parent.parent / "demo" / "lab.config.yaml"
    )
    assert config.safety.authorized is True
    assert config.safety.lab_mode is True
    assert config.lab.host_overrides["aegis-lab.test"] == ["127.0.0.1"]
    assert config.http.ports == [8765]
    assert warnings == []


def test_generic_timeout_applies_to_network_sections(tmp_path: Path) -> None:
    path = tmp_path / "config.yaml"
    path.write_text("scan:\n  timeout: 1.5\n", encoding="utf-8")
    config, warnings = load_config(path)
    assert warnings == []
    assert config.http.timeout == 1.5
    assert config.dns.timeout == 1.5
    assert config.ssl.timeout == 1.5


def test_section_timeout_overrides_generic_timeout(tmp_path: Path) -> None:
    path = tmp_path / "config.yaml"
    path.write_text(
        "scan:\n  timeout: 1.5\ndns:\n  timeout: 0.5\n",
        encoding="utf-8",
    )
    config, _ = load_config(path)
    assert config.http.timeout == 1.5
    assert config.dns.timeout == 0.5
    assert config.ssl.timeout == 1.5
