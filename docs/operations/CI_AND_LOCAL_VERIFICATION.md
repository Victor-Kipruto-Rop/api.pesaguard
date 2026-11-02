# PesaGuard CI and local verification

## GitHub Actions billing restriction

The GitHub Actions job pages observed on 2026-11-02 for the unit-test, PostgreSQL/Redis/Redpanda integration, Docker build, dependency audit, secret scan, Python scan, frontend scan and Sourcery jobs all show: `The job was not started because your account is locked due to a billing issue.` These are runner/account provisioning failures, not test assertion failures. Restore Actions billing to use the existing GitHub workflows, or mirror the repository to GitLab and run the pipeline defined in `.gitlab-ci.yml`.

## GitLab CI

The pipeline defines quality, unit-test, service-integration, dependency-audit, Python-security and Docker-build stages. It uses CI-only credentials and disposable Postgres/Redis/Redpanda services. The Docker build uses Docker-in-Docker and therefore requires a GitLab runner configured to permit privileged Docker services.

The pipeline is a repository configuration only. It does not create a GitLab project, configure a runner, mirror the repository, or prove a successful pipeline run.

## Windows local verification

From the repository root in PowerShell:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\scripts\ci-local.ps1
```

For live Postgres, Redis and Redpanda integration tests:

```powershell
.\scripts\ci-local.ps1 -Integration
```

Keep test services running after verification:

```powershell
.\scripts\ci-local.ps1 -Integration -KeepServices
```

Skip dependency installation if the current virtual environment is already provisioned:

```powershell
.\scripts\ci-local.ps1 -SkipInstall
```

The test Compose file binds only to loopback and uses isolated test credentials, disposable database storage and a dedicated Compose project. It must never be pointed at production endpoints or production credentials.

## Verification evidence policy

A source change, a pipeline configuration, or a workflow queued in GitHub is not a passing test. Record the exact commit SHA, runner, command, exit status and test summary for every verification. Keep the PR draft until required checks and release approvals are complete.
