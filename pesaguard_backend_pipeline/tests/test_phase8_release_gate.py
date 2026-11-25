import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))

from verify_phase8_release import REQUIRED_EVIDENCE, main, verify


REVISION = "a" * 40
DIGEST = "sha256:" + "b" * 64


def complete_evidence():
    return {
        **{key: "evidence://release/" + key for key in REQUIRED_EVIDENCE},
        "release_revision": REVISION,
        "staging_revision": REVISION,
        "image_digest": DIGEST,
    }


def test_phase8_gate_accepts_complete_evidence_for_exact_staged_artifact():
    result = verify(
        complete_evidence(),
        expected_revision=REVISION,
        expected_digest=DIGEST,
    )

    assert result["complete"] is True
    assert result["missing"] == []
    assert result["invalid"] == []


def test_phase8_gate_blocks_missing_approvals_and_external_evidence():
    evidence = complete_evidence()
    del evidence["legal_privacy_approval"]
    del evidence["backup_restore_evidence"]

    result = verify(
        evidence,
        expected_revision=REVISION,
        expected_digest=DIGEST,
    )

    assert result["complete"] is False
    assert result["missing"] == ["legal_privacy_approval", "backup_restore_evidence"]


def test_phase8_gate_blocks_artifact_or_staging_revision_mismatch():
    evidence = complete_evidence()
    evidence["staging_revision"] = "c" * 40
    evidence["image_digest"] = "sha256:" + "d" * 64

    result = verify(
        evidence,
        expected_revision=REVISION,
        expected_digest=DIGEST,
    )

    assert result["complete"] is False
    assert result["invalid"] == ["staging_revision", "image_digest"]


def test_phase8_cli_reads_evidence_without_printing_references(monkeypatch, capsys):
    evidence = complete_evidence()
    monkeypatch.setenv("PRODUCTION_RELEASE_EVIDENCE_JSON", json.dumps(evidence))
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "verify_phase8_release.py",
            "--expected-revision",
            REVISION,
            "--expected-digest",
            DIGEST,
        ],
    )

    assert main() == 0
    output = capsys.readouterr().out
    assert '"complete": true' in output
    assert "evidence://release/" not in output
