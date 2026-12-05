"""Actual synthetic local attachment bytes, no invented remote file identity."""

import base64
import hashlib
import importlib.util
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "prepare_gedcom_upload.py"
spec = importlib.util.spec_from_file_location("gedcom_upload", SCRIPT)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def test_exact_original_and_missing_attachment(tmp_path):
    path = tmp_path / "synthetic.ged"
    raw = b"0 HEAD\r\n1 CHAR UTF-8\r\n0 TRLR\r\n"
    path.write_bytes(raw)
    result = module.prepare(path, "retry-key", "synthetic-increment")
    assert base64.b64decode(result["content_base64"]) == raw
    assert result["sha256"] == hashlib.sha256(raw).hexdigest()
    assert result["byte_size"] == len(raw)
    assert result["previous_increment_id"] == "synthetic-increment"
    assert module.prepare(path, "retry-key", "synthetic-increment") == result
    path.unlink()
    with pytest.raises(ValueError, match="gedcom_attachment_unavailable"):
        module.prepare(path, "retry-key")


def test_size_limit_does_not_silently_truncate(tmp_path):
    path = tmp_path / "synthetic.ged"
    path.write_bytes(b"x" * (module.MAX_BYTES + 1))
    with pytest.raises(ValueError, match="too_large"):
        module.prepare(path, "retry-key")
