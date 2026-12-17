from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from core.auditor import audit_target, compute_attestation_sha256
from core.build_registry import AttestationIntegrityError, build_registry