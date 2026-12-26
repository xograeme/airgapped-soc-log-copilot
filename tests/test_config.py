"""Unit tests for air-gapped configuration and loopback guard."""

from pathlib import Path
import pytest

from soc_copilot.core.config import AppConfig, load_config

_CONFIG_ENV_VARS = (
    "OLLAMA_HOST",
    "OLLAMA_MODEL",
    "OLLAMA_NUM_CTX",
    "DB_PATH",
    "ALERT_THRESHOLD",
    "LLM_TIMEOUT_SECONDS",
    "ESCALATE_THRESHOLD",
)


@pytest.fixture(autouse=True)
def _isolate_config_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Clear config environment variables so tests do not depend on live os.environ."""
    for var in _CONFIG_ENV_VARS:
        monkeypatch.delenv(var, raising=False)


def test_default_config_is_valid() -> None:
    cfg = AppConfig()
    assert cfg.ollama_host == "http://127.0.0.1:11434"
    assert cfg.ollama_model == "llama3.1:latest"
    assert cfg.ollama_num_ctx == 4096
    assert cfg.db_path == Path("soc_audit.db")
    assert cfg.alert_threshold == 5


def test_localhost_host_is_accepted() -> None:
    cfg = AppConfig(ollama_host="http://localhost:11434")
    assert cfg.ollama_host == "http://localhost:11434"


@pytest.mark.parametrize(
    "external_url",
    [
        "http://8.8.8.8:11434",
        "https://api.openai.com/v1",
        "http://192.168.1.50:11434",
        "http://10.0.0.10:11434",
        "ftp://127.0.0.1:11434",
    ],
)
def test_non_loopback_host_raises_value_error(external_url: str) -> None:
    with pytest.raises(ValueError, match="Air-gap violation"):
        AppConfig(ollama_host=external_url)


def test_load_config_from_env_file(tmp_path: Path) -> None:
    env_file = tmp_path / ".env.test"
    env_file.write_text(
        "OLLAMA_HOST=http://localhost:11435\n"
        "OLLAMA_MODEL=mistral:7b\n"
        "OLLAMA_NUM_CTX=8192\n"
        "DB_PATH=custom_audit.db\n"
        "ALERT_THRESHOLD=3\n"
        "LLM_TIMEOUT_SECONDS=90\n"
        "ESCALATE_THRESHOLD=8\n",
        encoding="utf-8",
    )
    cfg = load_config(env_file)
    assert cfg.ollama_host == "http://localhost:11435"
    assert cfg.ollama_model == "mistral:7b"
    assert cfg.ollama_num_ctx == 8192
    assert cfg.db_path == Path("custom_audit.db")
    assert cfg.alert_threshold == 3
    assert cfg.llm_timeout_seconds == 90
    assert cfg.escalate_threshold == 8


@pytest.mark.parametrize(
    "kwargs,match",
    [
        ({"alert_threshold": 0}, "ALERT_THRESHOLD must be between 1 and 10000"),
        ({"alert_threshold": 10001}, "ALERT_THRESHOLD must be between 1 and 10000"),
        ({"llm_timeout_seconds": 0}, "LLM_TIMEOUT_SECONDS must be between 1 and 600"),
        ({"llm_timeout_seconds": 601}, "LLM_TIMEOUT_SECONDS must be between 1 and 600"),
        ({"escalate_threshold": 11}, "ESCALATE_THRESHOLD must be between 1 and 10"),
    ],
)
def test_config_numeric_bounds_validation(kwargs: dict[str, int], match: str) -> None:
    with pytest.raises(ValueError, match=match):
        AppConfig(**kwargs)


def test_load_config_non_integer_env_var_raises_clean_error(tmp_path: Path) -> None:
    env_file = tmp_path / ".env.bad"
    env_file.write_text("ALERT_THRESHOLD=not_a_number\n", encoding="utf-8")
    with pytest.raises(ValueError, match="Configuration error: ALERT_THRESHOLD must be an integer"):
        load_config(env_file)


def test_ipv6_loopback_host_is_accepted() -> None:
    cfg = AppConfig(ollama_host="http://[::1]:11434")
    assert cfg.ollama_host == "http://[::1]:11434"


@pytest.mark.parametrize(
    "bad_host",
    [
        "http://user:pass@127.0.0.1:11434",
        "http://evil.com@127.0.0.1:11434",
        "http://127.0.0.1@evil.com:11434",
        "http://localhost.:11434",
        "http://127.0.0.1:abc",
        "http://127.0.0.1:99999",
        "http://127.0.0.1:0",
        "http://127.0.0.1:11434\r\n",
        "http://127.0.0.1:11434\t",
        "http://127.0.0.1:11434/extra",
        "http://127.0.0.1:11434?a=1",
        "http://127.0.0.1:11434?",
        "http://127.0.0.1:11434#frag",
        "http://127.0.0.1:11434#",
    ],
)
def test_url_credentials_and_invalid_ports_rejected(bad_host: str) -> None:
    with pytest.raises(ValueError, match="Air-gap violation"):
        AppConfig(ollama_host=bad_host)


def test_blank_ollama_model_rejected() -> None:
    with pytest.raises(ValueError, match="OLLAMA_MODEL must be a non-empty string"):
        AppConfig(ollama_model="   ")


def test_load_config_env_precedence_bare_keys_and_no_global_mutation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env_file = tmp_path / ".env.prec"
    env_file.write_text(
        "OLLAMA_MODEL=from_dotenv\n"
        "ALERT_THRESHOLD=\n"
        "DB_PATH\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("OLLAMA_MODEL", "from_os_env")
    monkeypatch.setenv("DB_PATH", "env_audit.db")
    monkeypatch.delenv("ALERT_THRESHOLD", raising=False)

    # Default override=False: os.environ wins, bare key DB_PATH does not clobber, empty ALERT_THRESHOLD uses default
    cfg_default = load_config(env_file)
    assert cfg_default.ollama_model == "from_os_env"
    assert cfg_default.db_path == Path("env_audit.db")
    assert cfg_default.alert_threshold == 5

    # Explicit override=True: non-None .env values win, bare key still ignored
    cfg_override = load_config(env_file, override=True)
    assert cfg_override.ollama_model == "from_dotenv"
    assert cfg_override.db_path == Path("env_audit.db")


def test_ollama_model_whitespace_is_stripped(tmp_path: Path) -> None:
    cfg = AppConfig(ollama_model="  llama3.1:latest  ")
    assert cfg.ollama_model == "llama3.1:latest"

    env_file = tmp_path / ".env.space"
    env_file.write_text('OLLAMA_MODEL="  qwen2.5:7b  "\n', encoding="utf-8")
    loaded = load_config(env_file)
    assert loaded.ollama_model == "qwen2.5:7b"


def test_host_whitespace_and_empty_port_rejected() -> None:
    for bad_host in (
        " http://127.0.0.1:11434",
        "http://127.0.0.1:11434 ",
        "http://127.0.0.1:",
        "http://[::1]:",
    ):
        with pytest.raises(ValueError, match="Air-gap violation"):
            AppConfig(ollama_host=bad_host)


def test_bool_config_values_are_rejected() -> None:
    for kwargs in (
        {"ollama_num_ctx": True},
        {"alert_threshold": True},
        {"llm_timeout_seconds": True},
        {"escalate_threshold": True},
    ):
        with pytest.raises(ValueError, match="not a boolean"):
            AppConfig(**kwargs)


def test_ollama_num_ctx_bounds_and_escalate_threshold_zero_rejected() -> None:
    with pytest.raises(ValueError, match="OLLAMA_NUM_CTX must be between 512 and 32768"):
        AppConfig(ollama_num_ctx=511)
    with pytest.raises(ValueError, match="OLLAMA_NUM_CTX must be between 512 and 32768"):
        AppConfig(ollama_num_ctx=32769)
    with pytest.raises(ValueError, match="ESCALATE_THRESHOLD must be between 1 and 10"):
        AppConfig(escalate_threshold=0)
