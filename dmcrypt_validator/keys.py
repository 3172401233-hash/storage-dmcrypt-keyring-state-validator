"""Deterministic key-fingerprint helpers.

Real dm-crypt tables carry the raw volume key in the kernel table; a mapping
therefore keeps using the key it was created with even after the userspace
keyring entry is replaced or removed.  This module gives the simulator a
stable, collision-resistant identity for key material so the analyzer can
compare the *cached* effective key of every mapping with the current keyring
payload and the LUKS header authority.

These helpers are modelling utilities (SHA-256 fingerprints), not a LUKS
key derivation implementation.
"""

from __future__ import annotations

import hashlib
from typing import Union

FP_LENGTH = 16

KeyMaterial = Union[str, bytes]


def fingerprint_material(material):
    """Return a 16-hex-char fingerprint for hex key material or raw text/bytes."""
    if isinstance(material, bytes):
        raw = material
    else:
        text = str(material)
        try:
            raw = bytes.fromhex(text)
        except ValueError:
            raw = text.encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:FP_LENGTH]


def key_material(label):
    """Derive a deterministic 32-byte (64 hex char) key material for a label."""
    seed = "dmcrypt-validator:key-material:" + str(label)
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()


def key_fp(label):
    """Return the fingerprint of the deterministic key identified by ``label``."""
    return fingerprint_material(key_material(label))


def describe_fp(fp):
    return fp if fp else "<none>"
