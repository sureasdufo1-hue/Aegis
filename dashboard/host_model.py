"""Optional model lifetime entered by the host CLI before HTTP serving.

The fixed executable/cache location records remain in owned_runtime. Private
configuration selects existing output/review directories and a finite budget,
never a model, endpoint, executable, cache or download policy.
"""
from __future__ import annotations

import importlib
import json
import sys
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass
from pathlib import Path

from analyzer.ai.providers.owned_runtime import make_provider_session
from dashboard.bootstrap import _local_path, _read_file


class HostModelUnavailable(ValueError):
    """A fixed configuration error without private paths or native output."""


@dataclass(frozen=True, repr=False)
class HostModelConfig:
    output_directory: Path
    review_directory: Path
    max_generate_requests: int


def load_model_config(path):
    def need(value):
        if not value:
            raise HostModelUnavailable("HOST_MODEL_CONFIGURATION_UNAVAILABLE")

    def unique(pairs):
        result = {}
        for key, value in pairs:
            need(key not in result)
            result[key] = value
        return result

    try:
        value = json.loads(_read_file(path, 16384).decode("utf-8-sig"), object_pairs_hook=unique)
        need(type(value) is dict and set(value) == {"schema_version", "output_directory", "review_directory", "max_generate_requests"} and
             type(value["schema_version"]) is int and value["schema_version"] == 1 and
             type(value["max_generate_requests"]) is int and 1 <= value["max_generate_requests"] <= 32)
        output, review = (_local_path(value[key]) for key in ("output_directory", "review_directory"))
        need(output.is_dir() and review.is_dir())
        return HostModelConfig(output, review, value["max_generate_requests"])
    except (OSError, UnicodeError, ValueError, TypeError, KeyError, RecursionError):
        raise HostModelUnavailable("HOST_MODEL_CONFIGURATION_UNAVAILABLE") from None


def _state(application, *, requested, status, started, error=None):
    state = application.state.host_console_bootstrap
    state.update(model_requested=requested, model_status=status, model_started=started,
                 ai_generation_enabled=status == "ACTIVE", model_error=error)


@contextmanager
def optional_host_model(application, config_path):
    """Keep Core serving after an optional startup failure; own only this CLI's model."""
    api = importlib.import_module("dashboard.app")
    if api.app is not application:
        raise HostModelUnavailable("HOST_MODEL_APPLICATION_MISMATCH")

    configure = getattr(api, "configure_observation_briefings", None)
    if not callable(configure):
        _state(application, requested=config_path is not None,
               status="UNAVAILABLE" if config_path is not None else "NOT_REQUESTED", started=False,
               error="HOST_OBSERVATION_MODEL_API_UNAVAILABLE" if config_path is not None else None)
        yield None
        return

    def disable():
        try:
            configure(provider_session=None, review_directory=None)
            return True
        except Exception:  # noqa: BLE001 - Cleanup must still run when callback disabling fails.
            return False

    if not disable():
        _state(application, requested=config_path is not None, status="UNAVAILABLE", started=None,
               error="HOST_OBSERVATION_MODEL_DISABLE_UNAVAILABLE")
        yield None
        return
    if config_path is None:
        _state(application, requested=False, status="NOT_REQUESTED", started=False)
        yield None
        return
    try:
        config = load_model_config(config_path)
    except HostModelUnavailable:
        _state(application, requested=True, status="UNAVAILABLE", started=False,
               error="HOST_MODEL_CONFIGURATION_UNAVAILABLE")
        yield None
        return
    try:
        session = make_provider_session(config.output_directory, max_generate_requests=config.max_generate_requests)()
        provider = session.__enter__()
    except Exception:  # noqa: BLE001 - Optional native startup errors never reveal native/private exception text.
        disable()
        _state(application, requested=True, status="UNAVAILABLE", started=None,
               error="HOST_OWNED_MODEL_START_UNAVAILABLE")
        yield None
        return
    try:
        provider_session = lambda: nullcontext(provider)
        provider_session.remaining_generate_requests = provider.remaining_generate_requests
        configure(provider_session=provider_session, review_directory=config.review_directory)
    except Exception:  # noqa: BLE001 - A partially configured callback must not outlive its owned server.
        failure = sys.exc_info()
        disable()
        clean = True
        try:
            session.__exit__(*failure)
        except Exception:  # noqa: BLE001 - Report cleanup failure without leaking native/private text.
            clean = False
        _state(application, requested=True, status="UNAVAILABLE", started=False if clean else None,
               error="HOST_OBSERVATION_MODEL_CONFIGURATION_UNAVAILABLE" if clean else "HOST_OWNED_MODEL_CLEANUP_UNVERIFIED")
        yield None
        return
    _state(application, requested=True, status="ACTIVE", started=True)
    try:
        yield provider
    finally:
        failure = sys.exc_info()
        disabled = disable()
        try:
            session.__exit__(*failure)
        except Exception:  # noqa: BLE001 - Preserve uncertainty; never stop or adopt another model process.
            _state(application, requested=True, status="CLEANUP_UNVERIFIED", started=None,
                   error="HOST_OWNED_MODEL_CLEANUP_UNVERIFIED")
        else:
            _state(application, requested=True, status="STOPPED" if disabled else "UNAVAILABLE", started=False,
                   error=None if disabled else "HOST_OBSERVATION_MODEL_DISABLE_UNAVAILABLE")
