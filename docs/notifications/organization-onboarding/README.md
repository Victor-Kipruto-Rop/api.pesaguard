# Organization onboarding notifications

This folder documents notification events 16–28 and their integration with the onboarding state machine. The API owns state transitions and queues messages transactionally through the communications outbox. The scheduled workflow worker owns asynchronous provisioning.

## Status

See [implementation report](IMPLEMENTATION_REPORT.md) for verified code paths, test results, and production blockers. Provider acceptance and final inbox delivery require environment evidence and are not inferred from local code.

## Documents

Catalogue, workflow, event mapping, verification, provisioning, delivery, deduplication, security, API, schema, tests, and operations are covered in the linked documents in this directory.
