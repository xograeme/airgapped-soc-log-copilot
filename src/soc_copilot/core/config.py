"""Air-gapped application configuration and loopback enforcement."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping
from urllib.parse import urlparse

from dotenv import dotenv_values

ALLOWED_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


@dataclass(frozen=True)
class AppConfig:
    """Immutable configuration enforcing local loopback LLM inference."""

    ollama_host: str = "http://127.0.0.1:11434"
    ollama_model: str = "llama3.1:latest"
    ollama_num_ctx: int = 4096
    db_path: Path = Path("soc_audit.db")
    alert_threshold: int = 5
    llm_timeout_seconds: int = 60
    escalate_threshold: int | None = None
    window_seconds: int = 300
    session_ttl_seconds: int = 1800

    def __post_init__(self) -> None:
        if self.ollama_host != self.ollama_host.strip():
            raise ValueError(
                f"Air-gap violation: OLLAMA_HOST must not contain leading or trailing "
                f"whitespace, got '{self.ollama_host}'."
            )
        if any(ch in self.ollama_host for ch in ("\r", "\n", "\t")):
            raise ValueError(
                f"Air-gap violation: OLLAMA_HOST must not contain control or tab characters, "
                f"got '{self.ollama_host}'."
            )
        parsed = urlparse(self.ollama_host)
        if (
            parsed.scheme not in {"http", "https"}
            or not self.ollama_host.startswith(f"{parsed.scheme}://")
            or parsed.hostname not in ALLOWED_LOOPBACK_HOSTS
            or parsed.username is not None
            or parsed.password is not None
            or parsed.path != ""
            or parsed.params != ""
            or parsed.query != ""
            or parsed.fragment != ""
            or parsed.netloc.endswith(":")
            or "?" in self.ollama_host
            or "#" in self.ollama_host
        ):
            raise ValueError(
                f"Air-gap violation: OLLAMA_HOST must bind strictly to loopback "
                f"({sorted(ALLOWED_LOOPBACK_HOSTS)}) using lowercase http/https without credentials, paths, or query/fragment, "
                f"got '{self.ollama_host}'."
            )
        try:
            port = parsed.port
        except ValueError as exc:
            raise ValueError(
                f"Air-gap violation: invalid port in OLLAMA_HOST '{self.ollama_host}'."
            ) from exc
        if port is not None and not (1 <= port <= 65535):
            raise ValueError(
                f"Air-gap violation: OLLAMA_HOST port must be between 1 and 65535, got {port}."
            )
        if not isinstance(self.ollama_model, str) or not self.ollama_model.strip():
            raise ValueError("Configuration error: OLLAMA_MODEL must be a non-empty string.")
        object.__setattr__(self, "ollama_model", self.ollama_model.strip())
        for config_name, value in (
            ("OLLAMA_NUM_CTX", self.ollama_num_ctx),
            ("ALERT_THRESHOLD", self.alert_threshold),
            ("LLM_TIMEOUT_SECONDS", self.llm_timeout_seconds),
            ("ESCALATE_THRESHOLD", self.escalate_threshold),
            ("WINDOW_SECONDS", self.window_seconds),
            ("SESSION_TTL_SECONDS", self.session_ttl_seconds),
        ):
            if config_name == "ESCALATE_THRESHOLD" and value is None:
                continue
            if isinstance(value, bool):
                raise ValueError(
                    f"{config_name} must be an integer, not a boolean, got {value!r}."
                )
            if not isinstance(value, int):
                raise ValueError(f"{config_name} must be an integer, got {value!r}.")
        if not (512 <= self.ollama_num_ctx <= 32768):
            raise ValueError(
                f"OLLAMA_NUM_CTX must be between 512 and 32768, got {self.ollama_num_ctx}."
            )
        if not (1 <= self.alert_threshold <= 10000):
            raise ValueError(
                f"ALERT_THRESHOLD must be between 1 and 10000, got {self.alert_threshold}."
            )
        if not (1 <= self.llm_timeout_seconds <= 600):
            raise ValueError(
                f"LLM_TIMEOUT_SECONDS must be between 1 and 600, got {self.llm_timeout_seconds}."
            )
        if self.escalate_threshold is not None and not (1 <= self.escalate_threshold <= 10):
            raise ValueError(
                f"ESCALATE_THRESHOLD must be between 1 and 10 when set, got {self.escalate_threshold}."
            )
        if not (1 <= self.window_seconds <= 86400):
            raise ValueError(
                f"WINDOW_SECONDS must be between 1 and 86400, got {self.window_seconds}."
            )
        if not (1 <= self.session_ttl_seconds <= 604800):
            raise ValueError(
                f"SESSION_TTL_SECONDS must be between 1 and 604800, got {self.session_ttl_seconds}."
            )


def _parse_int_env(
    var_name: str,
    default: str,
    env_map: Mapping[str, str | None] | None = None,
) -> int:
    source = env_map if env_map is not None else os.environ
    raw_val = source.get(var_name)
    raw = (raw_val if raw_val is not None else default).strip()
    if not raw:
        raw = default
    try:
        return int(raw)
    except ValueError as exc:
        raise ValueError(
            f"Configuration error: {var_name} must be an integer, got '{raw}'."
        ) from exc


def load_config(env_path: str | Path | None = None, *, override: bool = False) -> AppConfig:
    """Load configuration from .env file and environment variables.

    Environment variables take precedence over .env values by default unless override=True.
    Does not mutate os.environ and ignores bare keys (None values) in .env files.
    """
    raw_dotenv = dotenv_values(dotenv_path=env_path) if env_path is not None else dotenv_values()
    file_vals: dict[str, str] = {k: v for k, v in raw_dotenv.items() if v is not None}
    if override:
        env_map: Mapping[str, str | None] = {**os.environ, **file_vals}
    else:
        env_map = {**file_vals, **os.environ}

    raw_escalate = (env_map.get("ESCALATE_THRESHOLD") or "").strip()
    escalate_val = (
        _parse_int_env("ESCALATE_THRESHOLD", raw_escalate, env_map) if raw_escalate else None
    )

    return AppConfig(
        ollama_host=env_map.get("OLLAMA_HOST") or "http://127.0.0.1:11434",
        ollama_model=env_map.get("OLLAMA_MODEL") or "llama3.1:latest",
        ollama_num_ctx=_parse_int_env("OLLAMA_NUM_CTX", "4096", env_map),
        db_path=Path(env_map.get("DB_PATH") or "soc_audit.db"),
        alert_threshold=_parse_int_env("ALERT_THRESHOLD", "5", env_map),
        llm_timeout_seconds=_parse_int_env("LLM_TIMEOUT_SECONDS", "60", env_map),
        escalate_threshold=escalate_val,
        window_seconds=_parse_int_env("WINDOW_SECONDS", "300", env_map),
        session_ttl_seconds=_parse_int_env("SESSION_TTL_SECONDS", "1800", env_map),
    )
