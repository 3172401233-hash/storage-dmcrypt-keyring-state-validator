"""dm-crypt keyring / mapping state validator.

A stdlib-only verification model for the failure mode described in the task:
after a LUKS keyring rotation the old dm-crypt mapping keeps its cached master
key while a second path opens the same backing device with the rotated key,
producing two mappings that both look healthy.

The package never talks to the kernel or opens LUKS volumes; it replays a
declarative event stream and verifies key fingerprints, block-device
ownership, mount competition, suspend failures and recovery ordering.

Compatible with Python 3.8.2.
"""

from .keys import fingerprint_material, key_fp, key_material
from .model import (
    Conflict,
    Device,
    DeviceEncryptionState,
    Diagnostic,
    Finding,
    KeyringEntry,
    Mapping,
    Mount,
    PathObservation,
    RecoveryStep,
    SuspendAttempt,
)
from .engine import (
    EventError,
    SystemState,
    apply_event,
    replay,
    replay_scenario,
    canonicalize_ref,
    find_keyring_entry,
    authority_for,
    load_scenario,
)
from .analyzer import analyze
from .recovery import build_recovery_plan, plan_to_events
from .reboot import PersistentConfig, simulate_reboot
from .scenarios import build_conflict_scenario
from .report import render_text, report_to_json

__version__ = "1.0.0"

__all__ = [
    "fingerprint_material",
    "key_fp",
    "key_material",
    "Conflict",
    "Device",
    "DeviceEncryptionState",
    "Diagnostic",
    "Finding",
    "KeyringEntry",
    "Mapping",
    "Mount",
    "PathObservation",
    "RecoveryStep",
    "SuspendAttempt",
    "EventError",
    "SystemState",
    "apply_event",
    "replay",
    "replay_scenario",
    "canonicalize_ref",
    "find_keyring_entry",
    "authority_for",
    "load_scenario",
    "analyze",
    "build_recovery_plan",
    "plan_to_events",
    "PersistentConfig",
    "simulate_reboot",
    "build_conflict_scenario",
    "render_text",
    "report_to_json",
    "__version__",
]
