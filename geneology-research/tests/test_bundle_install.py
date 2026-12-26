"""Synthetic offline publication and interrupted replacement coverage."""

import hashlib
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import bundle_install as bundle
from installed_package import PackageError


def source_at(root, version="0.29.0"):
    files = {}
    for name in bundle.SKILLS:
        for relative, content in {
            "SKILL.md": f'---\nname: {name}\nmetadata:\n  version: "{version}"\n---\n',
            "LICENSE": "Synthetic license\n",
            "agents/openai.yaml": "interface: {}\n",
            "THIRD_PARTY_NOTICES.md": "Synthetic notice\n",
            "scripts/check_suite.py": "# synthetic checker\n",
        }.items():
            target = root / name / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content)
            files[f"{name}/{relative}"] = hashlib.sha256(
                target.read_bytes()
            ).hexdigest()
    (root / "release-manifest.json").write_text(
        json.dumps(
            {
                "schema_version": 2,
                "skills": list(bundle.SKILLS),
                "version": version,
                "files": files,
            }
        )
    )
    return root


def test_clean_install_and_rollback(tmp_path):
    source = source_at(tmp_path / "source")
    destination = tmp_path / "skills"
    unrelated = destination / "other-skill"
    unrelated.mkdir(parents=True)
    (unrelated / "SKILL.md").write_text("synthetic unrelated")
    result = bundle.install_suite(source, destination, tmp_path / "backups")
    assert set(json.loads((destination / bundle.RECEIPT).read_text())) == set(
        bundle.SKILLS
    )
    assert not (destination / bundle.PENDING).exists()
    bundle.rollback_suite(destination, Path(result["backup"]))
    assert not (destination / bundle.RECEIPT).exists()
    assert all(not (destination / name).exists() for name in bundle.SKILLS)
    assert (unrelated / "SKILL.md").read_text() == "synthetic unrelated"


@pytest.mark.parametrize("failure", range(1, 7))
def test_each_interrupted_replacement_recovers_single_legacy(
    tmp_path, monkeypatch, failure
):
    source = source_at(tmp_path / "source")
    destination = tmp_path / "skills"
    legacy = destination / "geneology-research"
    legacy.mkdir(parents=True)
    (legacy / "SKILL.md").write_text("synthetic legacy")
    before = bundle.inventory(legacy)
    original = bundle.replace_tree
    count = 0

    def interrupted(*args):
        nonlocal count
        original(*args)
        count += 1
        if count == failure:
            raise KeyboardInterrupt("synthetic interruption")

    monkeypatch.setattr(bundle, "replace_tree", interrupted)
    with pytest.raises(KeyboardInterrupt):
        bundle.install_suite(
            source, destination, tmp_path / "backups", replace_with_backup=True
        )
    assert (destination / bundle.PENDING).exists()
    with pytest.raises(PackageError, match="recover-suite"):
        bundle.install_suite(
            source, destination, tmp_path / "backups", replace_with_backup=True
        )
    bundle.recover_suite(destination)
    assert bundle.inventory(legacy) == before
    assert all(
        not (destination / name).exists()
        for name in bundle.SKILLS
        if name != "geneology-research"
    )
    assert not (destination / bundle.PENDING).exists()


def test_update_and_complete_rollback(tmp_path):
    destination = tmp_path / "skills"
    backups = tmp_path / "backups"
    bundle.install_suite(source_at(tmp_path / "old"), destination, backups)
    previous = (destination / bundle.RECEIPT).read_bytes()
    result = bundle.install_suite(
        source_at(tmp_path / "new", "0.30.0"), destination, backups
    )
    bundle.rollback_suite(destination, Path(result["backup"]))
    assert (destination / bundle.RECEIPT).read_bytes() == previous
    assert all(
        "0.29.0" in (destination / name / "SKILL.md").read_text()
        for name in bundle.SKILLS
    )


@pytest.mark.parametrize("mode", ["modified", "missing", "mixed"])
def test_rejects_changed_installation(tmp_path, mode):
    source = source_at(tmp_path / "source")
    destination = tmp_path / "skills"
    backups = tmp_path / "backups"
    bundle.install_suite(source, destination, backups)
    target = destination / bundle.SKILLS[0] / "SKILL.md"
    if mode == "missing":
        target.unlink()
    else:
        target.write_text(
            "synthetic changed" if mode == "modified" else "version 0.27.0"
        )
    with pytest.raises(PackageError, match="Mixed"):
        bundle.install_suite(source, destination, backups)


def test_source_and_staged_hashes(tmp_path, monkeypatch):
    source = source_at(tmp_path / "source")
    (source / bundle.SKILLS[0] / "LICENSE").write_text("changed")
    with pytest.raises(PackageError, match="manifest"):
        bundle.install_suite(source, tmp_path / "skills", tmp_path / "backups")
    source_at(source)
    original = bundle.shutil.copytree

    def changed(*args, **kwargs):
        result = original(*args, **kwargs)
        if Path(args[1]).parent.name == "stage":
            (Path(args[1]) / "LICENSE").write_text("changed during staging")
        return result

    monkeypatch.setattr(bundle.shutil, "copytree", changed)
    with pytest.raises(PackageError, match="staging"):
        bundle.install_suite(source, tmp_path / "skills", tmp_path / "backups")
    assert not (tmp_path / "skills" / bundle.PENDING).exists()


def test_recovery_preserves_unexpected_edit(tmp_path, monkeypatch):
    source = source_at(tmp_path / "source")
    destination = tmp_path / "skills"
    original = bundle.replace_tree

    def interrupted(*args):
        original(*args)
        raise OSError("synthetic failure")

    monkeypatch.setattr(bundle, "replace_tree", interrupted)
    with pytest.raises(OSError):
        bundle.install_suite(source, destination, tmp_path / "backups")
    target = destination / bundle.SKILLS[0] / "SKILL.md"
    target.write_text("synthetic user edit")
    with pytest.raises(PackageError, match="edited"):
        bundle.recover_suite(destination)
    assert target.read_text() == "synthetic user edit"


def test_cli_failure_and_legacy_guard(tmp_path):
    import os
    import subprocess

    source = source_at(tmp_path / "source")
    installer = Path(__file__).resolve().parents[1] / "scripts/installed_package.py"
    result = subprocess.run(
        [
            sys.executable,
            "-B",
            str(installer),
            "install-suite",
            "--source",
            str(source),
            "--skills-dir",
            str(source),
            "--backup-dir",
            str(tmp_path / "backup"),
        ],
        check=False,
        capture_output=True,
        text=True,
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
    )
    assert result.returncode == 1
    assert "must be separate" in result.stderr
    assert "Traceback" not in result.stderr
    from installed_package import install_locked

    with pytest.raises(PackageError, match="partial update"):
        install_locked(
            source / "geneology-research",
            tmp_path / "supplement",
            tmp_path / "skills",
            tmp_path / "backups",
            False,
        )


def test_recovery_preserves_changed_receipt(tmp_path, monkeypatch):
    destination = tmp_path / "skills"
    original = bundle.replace_tree

    def interrupted(*args):
        original(*args)
        raise OSError("synthetic interruption")

    monkeypatch.setattr(bundle, "replace_tree", interrupted)
    with pytest.raises(OSError):
        bundle.install_suite(
            source_at(tmp_path / "source"), destination, tmp_path / "backups"
        )
    (destination / bundle.RECEIPT).write_text('{"synthetic": {}}')
    with pytest.raises(PackageError, match="receipt was edited"):
        bundle.recover_suite(destination)
    assert (destination / bundle.RECEIPT).read_text() == '{"synthetic": {}}'
