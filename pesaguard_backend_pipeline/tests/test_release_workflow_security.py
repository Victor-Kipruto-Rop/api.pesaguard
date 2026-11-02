"""Release workflow contract checks for blocking security and database gates."""

from pathlib import Path

import yaml


BACKEND_ROOT = Path(__file__).resolve().parents[2]


def test_security_workflow_blocks_bandit_findings_and_scans_repository_secrets():
    workflow_path = BACKEND_ROOT / ".github" / "workflows" / "dependency-scan.yml"
    workflow = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))
    jobs = workflow["jobs"]
    python_steps = jobs["python-scan"]["steps"]
    bandit_step = next(
        step for step in python_steps
        if step.get("name") == "Scan Python code for security flaws (bandit)"
    )
    report_step = next(
        step for step in python_steps
        if step.get("name") == "Upload Bandit Security Report"
    )

    blocking_scans = [
        command for command in bandit_step["run"].splitlines()
        if command.strip().startswith("bandit ") and "-f txt" in command
    ]
    assert len(blocking_scans) == 1
    assert "|| true" not in blocking_scans[0]
    assert report_step["if"].startswith("always()")
    assert jobs["secret-scan"]["permissions"]["contents"] == "read"
    assert jobs["secret-scan"]["steps"][-1]["uses"] == "gitleaks/gitleaks-action@v2"


def test_ci_runs_backend_tests_and_reusable_integration_workflow():
    workflow_path = BACKEND_ROOT / ".github" / "workflows" / "ci.yml"
    workflow = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))
    test_step = next(
        step for step in workflow["jobs"]["test"]["steps"]
        if step.get("name") == "Run test suite"
    )

    assert "DATABASE_URL" in test_step["env"]
    assert "REDIS_URL" in test_step["env"]
    assert "pytest" in test_step["run"]
    assert workflow["jobs"]["integration"]["uses"] == (
        "./.github/workflows/integration-services.yml"
    )
    assert workflow["jobs"]["restore-drill"]["needs"] == ["test", "integration"]


def test_deploying_release_gate_provisions_and_tests_required_services():
    workflow_path = BACKEND_ROOT / ".github" / "workflows" / "release.yml"
    workflow = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))
    verify = workflow["jobs"]["verify"]
    steps = verify["steps"]
    step_names = [step.get("name", "") for step in steps]

    assert {"postgres", "redis"}.issubset(verify["services"])
    assert "Validate migrations against PostgreSQL" in step_names
    assert step_names.index("Validate migrations against PostgreSQL") < step_names.index(
        "Run tests"
    )
    test_step = next(step for step in steps if step.get("name") == "Run tests")
    assert "pytest" in test_step["run"]
    assert "JWT_SECRET_KEY" in test_step["env"]
    compile_step = next(step for step in steps if step.get("name") == "Compile Python modules")
    assert "compileall" in compile_step["run"]


def test_staging_deploys_only_from_staging_and_production_is_manual():
    workflow_path = BACKEND_ROOT / ".github" / "workflows" / "release.yml"
    workflow = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))
    # PyYAML's YAML 1.1 loader converts the key `on` to True.
    triggers = workflow.get("on", workflow.get(True, {}))
    manual_inputs = triggers["workflow_dispatch"]["inputs"]

    assert manual_inputs["promote_production"]["type"] == "boolean"
    assert manual_inputs["promote_production"]["default"] is False
    staging = workflow["jobs"]["staging"]
    production = workflow["jobs"]["production"]
    assert "refs/heads/staging" in staging["if"]
    assert "workflow_dispatch" in production["if"]
    assert "refs/heads/main" in production["if"]
    assert "inputs.promote_production" in production["if"]
    assert production["needs"] == ["publish", "staging"]


def test_release_builds_and_scans_the_backend_image():
    workflow_path = BACKEND_ROOT / ".github" / "workflows" / "release.yml"
    workflow = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))
    publish = workflow["jobs"]["publish"]
    build_step = next(
        step for step in publish["steps"]
        if step.get("name") == "Build and publish immutable image"
    )

    assert build_step["with"]["context"] == "."
    assert build_step["with"]["file"] == "infra/docker/Dockerfile"
    assert (BACKEND_ROOT / "infra" / "docker" / "Dockerfile").is_file()
    assert any(step.get("name") == "Scan published image" for step in publish["steps"])
