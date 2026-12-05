"""Dataclasses and finding codes for the dm-crypt state model."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional

# Severity levels, ordered most severe first.
SEV_CRITICAL = "critical"
SEV_ERROR = "error"
SEV_WARNING = "warning"
SEV_INFO = "info"

SEVERITY_ORDER = {
    SEV_CRITICAL: 0,
    SEV_ERROR: 1,
    SEV_WARNING: 2,
    SEV_INFO: 3,
}

# Finding / error codes emitted by the analyzer.
F_CONFLICT_DUAL_MAPPING = "CONFLICT_DUAL_MAPPING"
F_KEY_DIVERGENCE = "ENC_KEY_DIVERGENCE"
F_STALE_KEY = "ENC_STALE_CACHED_KEY"
F_KEY_UNRESOLVED = "ENC_KEY_UNRESOLVED"
F_KEYRING_REMOVED = "KEYRING_ENTRY_REMOVED"
F_KEYRING_DRIFT = "KEYRING_CACHE_DRIFT"
F_KEYRING_HEADER_DESYNC = "KEYRING_HEADER_DESYNC"
F_MOUNT_COMPETITION = "MOUNT_COMPETITION"
F_MOUNTPOINT_OVERMOUNT = "MOUNTPOINT_OVERMOUNT"
F_MOUNT_SUSPENDED = "MOUNT_ON_SUSPENDED"
F_MOUNT_REMOVED_MAPPING = "MOUNT_ON_REMOVED_MAPPING"
F_SUSPEND_FAILED = "SUSPEND_ATTEMPT_FAILED"
F_PATH_UNRESOLVED = "PATH_UNRESOLVED"
F_PATH_MAPPING_MISMATCH = "PATH_MAPPING_BACKING_MISMATCH"
F_MAPPING_REMOVED_WITH_MOUNTS = "MAPPING_REMOVED_WITH_HOLDERS"
F_INPUT_DIAGNOSTIC = "INPUT_DIAGNOSTIC"

# Encryption-state statuses for a backing device.
ST_OK = "OK"
ST_DIVERGENT = "DIVERGENT"
ST_DUPLICATE = "DUPLICATE"
ST_STALE = "STALE"
ST_UNVERIFIED = "UNVERIFIED"
ST_NO_MAPPING = "NO_MAPPING"


@dataclass
class Device:
    """A backing block device (LUKS container), canonical id is its main path."""

    id: str
    paths: List[str] = field(default_factory=list)
    luks_uuid: Optional[str] = None
    header_key_fp: Optional[str] = None
    cipher: str = "aes-xts-plain64"
    sector_size: int = 512
    header_version: int = 2
    added_seq: int = 0
    removed: bool = False
    key_rotations: List[Dict[str, Any]] = field(default_factory=list)


@dataclass
class KeyringEntry:
    """A kernel keyring entry carrying (or referencing) volume key material."""

    id: str
    description: str
    key_fp: Optional[str] = None
    key_material: Optional[str] = None
    passphrase_fp: Optional[str] = None
    serial: Optional[Any] = None
    status: str = "present"  # present | removed
    device: Optional[str] = None
    luks_uuid: Optional[str] = None
    added_seq: int = 0
    updated_seq: int = 0
    removed_seq: Optional[int] = None
    history: List[Dict[str, Any]] = field(default_factory=list)


@dataclass
class SuspendAttempt:
    seq: int
    mapping: str
    ok: bool
    error: Optional[str] = None
    note: Optional[str] = None


@dataclass
class Mapping:
    """A dm-crypt mapped block device and the key cached in its dm table."""

    name: str
    devnode: str
    backing: str  # canonical Device.id when resolution succeeded, else raw ref
    key_fp: Optional[str]
    key_source: str  # inline | keyring:<entry-id>
    created_seq: int
    dm_uuid: Optional[str] = None
    dev_major: Optional[int] = None
    dev_minor: Optional[int] = None
    cipher: str = "aes-xts-plain64"
    sector_size: int = 512
    keyring_id: Optional[str] = None
    via_path: Optional[str] = None
    suspended: bool = False
    exists: bool = True
    removed_seq: Optional[int] = None
    last_suspend_seq: Optional[int] = None
    last_resume_seq: Optional[int] = None
    suspend_attempts: List[SuspendAttempt] = field(default_factory=list)


@dataclass
class Mount:
    """A mount record; inactive records preserve late-unmount history."""

    mountpoint: str
    mapping: str
    fstype: str = "unknown"
    options: str = ""
    active: bool = True
    mounted_seq: int = 0
    unmounted_seq: Optional[int] = None
    source: Optional[str] = None
    error: Optional[str] = None


@dataclass
class PathObservation:
    seq: int
    path: str
    action: str
    target: Optional[str]
    canonical: Optional[str]
    resolved: bool
    mapping: Optional[str] = None
    note: Optional[str] = None


@dataclass
class Diagnostic:
    seq: int
    code: str
    message: str
    kind: Optional[str] = None


@dataclass
class Finding:
    code: str
    severity: str
    title: str
    detail: str
    refs: Dict[str, Any] = field(default_factory=dict)


@dataclass
class Conflict:
    device: str
    luks_uuid: Optional[str]
    mappings: List[str]
    key_groups: Dict[str, List[str]]
    authority_key_fp: Optional[str]
    authority_source: str
    stale_mappings: List[str]
    current_mappings: List[str]
    kind: str  # key-divergence | duplicate-same-key
    severity: str
    summary: str


@dataclass
class DeviceEncryptionState:
    device: str
    luks_uuid: Optional[str]
    header_key_fp: Optional[str]
    keyring_key_fp: Optional[str]
    mapping_keys: Dict[str, Optional[str]]
    status: str
    codes: List[str]


@dataclass
class RecoveryStep:
    order: int
    action: str
    target: str
    title: str
    command: Optional[str]
    rationale: str
    status: str  # pending | satisfied | manual
    event: Optional[Dict[str, Any]] = None
    refs: Dict[str, Any] = field(default_factory=dict)


@dataclass
class Report:
    """Full verification result; ``to_dict`` is JSON-serializable."""

    scenario: Optional[str]
    replay_seq: int
    summary: Dict[str, Any]
    mapping_views: List[Dict[str, Any]]
    conflicts: List[Dict[str, Any]]
    encryption: List[Dict[str, Any]]
    findings: List[Dict[str, Any]]
    recovery: List[Dict[str, Any]]

    def to_dict(self):
        return asdict(self)
