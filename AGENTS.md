# AGENTS.md

Guidance for coding agents working in this repository.

## Overview

QBit WORM Audit makes QQQ audit records write-once: database-enforced append-only audit tables (Postgres triggers plus an INSERT/SELECT-only app role), a hash chain over every audit row with signed checkpoints, a verification action and daily job, and sealed JSONL exports to an S3 Object Lock (COMPLIANCE) bucket through qbit-object-storage. Design: `docs/DESIGN.md`.

## Build commands

```bash
./mvnw compile
./mvnw test
./mvnw verify  # Checkstyle; JaCoCo: 70% instructions, 90% classes
```

Use the Maven 3.9.11 wrapper (Java 21); Maven 3.10 cannot read the parent POM. On Windows use `./mvnw.cmd`.

## Architecture

Package: `com.kingsrook.qbits.wormaudit`. Entry point: `WormAuditQBitProducer implements QBitMetaDataProducer<WormAuditQBitConfig>`. Config requires the host `backendName`; core audit tables must exist before production.

- `ddl`: reviewed Liquibase PostgreSQL template and safe renderer; public sidecar tables and owner-only retention purge.
- `guard`: immutable QQQ capabilities and value-free SQLSTATE mapping.
- `canonical`, `chain`, `checkpoint`: strict JCS v1, transaction/advisory-locked writer, explicit detail coverage, pinned Ed25519 ranges.
- `verify`: snapshot checks of content, continuity, coverage and checkpoints, starting at the purge anchor.
- `processes`: standard streamed ETL action, scheduled chainer and daily QAlerts producer; never app navigation entries.
- `model`: read-only tables, range record references and standard record child lists. No app-home widgets or export execution in phase (a).

PostgreSQL uses a transaction advisory lock; other backends require a single writer JVM.
Use `./mvnw.cmd -o verify` offline. PostgreSQL tests skip without Docker locally, but fail whenever `CI` is set.
Alert types use the
`wormaudit.*` namespace and are declared through core alert-type metadata.

## Invariants and naming

- Audit rows are never updated or deleted by the application; the only removal path is the audited retention purge through a separate database role, after the retention date.
- The chain and the sealed exports hash exactly what core wrote. Never add raw PHI to chain rows, checkpoints, exports, logs or alerts.
- Tables use lowercase snake_case with the `worm_audit_` prefix; backend names equal table names. Permissions use the full `worm_audit` prefix. Processes are table or record actions, never navigation entries.

## Code style

3-space indent, next-line braces, `return (x);`, flower-box Javadoc on classes and methods, fluent `withX()` setters. The shared parent enforces Checkstyle.

## Dependencies

The shared parent `com.kingsrook:qbit-build-parent:3.0.0-RC.1` supplies QQQ `4.3.0-RC.1` and Checkstyle. Use the staged Object Storage `0.2.0-RC.2` API.

## Local verification

Use the Maven wrapper on Java 21. The pinned Gitea workflow verifies the candidate with publication disabled. Start feature branches from develop and return by pull request. Never push `hotfix/*` or `release/*` branches by hand. Never publish manually.
