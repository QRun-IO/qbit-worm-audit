# Upgrading qbit-worm-audit

## Detail coverage table (0.1.0-RC.4)

Apply changeset `worm-audit:13` from the rendered DDL (or your copy of it) before or with the new jar. It takes the chain advisory lock, creates `worm_audit_chain_detail` with its append-only guards and grants, backfills it from the existing chain, and replaces `worm_audit_reject()`, `worm_audit_detail_coverage()` and `worm_audit_purge()`. The jar requires the table: its chain writer reads it every tick. The GIN index `worm_audit_chain_detail_coverage` is no longer used but is kept so an RC.3 writer still running during a rolling deploy keeps an indexed probe; a later changeset drops it. Memory and H2 hosts need no migration beyond creating the new table (the writer fills it).

## Table help bundle (unreleased)

Nothing to do. The qbit applies `help/qbit-worm-audit.yaml` at the end of `produce()`, filling only help slots the host has not set. No schema or seed changes: the settings row is still seeded by the database script (changeset `worm-audit:10`) and nothing else is seeded.

`WormAuditSettings.seed(config)` is now `@Deprecated` for PostgreSQL hosts (the script seeds row 1). It still works and remains the way for memory and H2 hosts to create row 1. The settings reader falls back to the configured values while the row is absent.

## Row dates on every table (unreleased)

Every `worm_audit_*` table now has the standard QQQ fields `createDate` and `modifyDate` (columns `create_date`, `modify_date`): the time the database row was written. They are bookkeeping. Nothing that is hashed, chained, signed, checkpointed, exported or verified reads them, and neither does retention or the purge, which keep reading the audit record's own timestamp. The recorded times (`chained_at`, `created_at`, `sealed_at`, `started_at`, `finished_at`, `requested_at`) are unchanged and remain the evidence.

**Apply changeset `worm-audit:14` before deploying the new jar.** The jar selects the two columns on every read of these tables: started against a database without them it stops at startup (`Cannot read WORM Audit Settings`) and writes nothing. The previous release keeps working once the columns exist (its inserts take both dates from the column default), so a rolling deployment is database first, then the jar.

A host with its own migrations runs this as the owner of the tables (PostgreSQL 11 or later):

```sql
ALTER TABLE public.worm_audit_chain
   ADD COLUMN IF NOT EXISTS create_date timestamptz NOT NULL DEFAULT now(),
   ADD COLUMN IF NOT EXISTS modify_date timestamptz NOT NULL DEFAULT now();
ALTER TABLE public.worm_audit_chain_detail
   ADD COLUMN IF NOT EXISTS create_date timestamptz NOT NULL DEFAULT now(),
   ADD COLUMN IF NOT EXISTS modify_date timestamptz NOT NULL DEFAULT now();
ALTER TABLE public.worm_audit_checkpoint
   ADD COLUMN IF NOT EXISTS create_date timestamptz NOT NULL DEFAULT now(),
   ADD COLUMN IF NOT EXISTS modify_date timestamptz NOT NULL DEFAULT now();
ALTER TABLE public.worm_audit_export
   ADD COLUMN IF NOT EXISTS create_date timestamptz NOT NULL DEFAULT now(),
   ADD COLUMN IF NOT EXISTS modify_date timestamptz NOT NULL DEFAULT now();
ALTER TABLE public.worm_audit_verification
   ADD COLUMN IF NOT EXISTS create_date timestamptz NOT NULL DEFAULT now(),
   ADD COLUMN IF NOT EXISTS modify_date timestamptz NOT NULL DEFAULT now();
ALTER TABLE public.worm_audit_purge
   ADD COLUMN IF NOT EXISTS create_date timestamptz NOT NULL DEFAULT now(),
   ADD COLUMN IF NOT EXISTS modify_date timestamptz NOT NULL DEFAULT now();
ALTER TABLE public.worm_audit_settings
   ADD COLUMN IF NOT EXISTS create_date timestamptz NOT NULL DEFAULT now();
UPDATE public.worm_audit_settings SET create_date = modify_date WHERE create_date > modify_date;
```

- **No row of a write-once table is updated, and no table is rewritten.** The six write-once tables refuse UPDATE even from their owner, so the migration does not need one. `now()` is not volatile, so PostgreSQL evaluates each default once and keeps it in the catalog; no row is touched and no row trigger fires. Every row that already exists shows the time of the migration in both columns. A host that also revokes UPDATE or locks the tables some other way needs nothing more, as long as the migration runs as the table owner.
- **The only UPDATE is on the settings row**, which is editable and not guarded. Its row is older than `create_date`, so it takes its `modify_date` (never created after it was last modified). A host that guards that table too can leave the statement out; the row then shows the time of the migration.
- **Locks.** Each `ALTER TABLE` holds its lock for an instant but waits for a running verification or export on that table, and appends queue behind it while it waits. Run it outside those jobs, or with a `lock_timeout` and a retry.
- **Writers.** The application's inserts set both dates in the insert they already run, to one value. The coverage trigger, the purge function and a previous-release writer take both from the column default in their own insert. No function or trigger is replaced.
- **Write-once tables:** `modify_date` equals `create_date` and never moves. Search indexing and other incremental readers should keep following the recorded times.
- **Settings:** the field `modify_date` is renamed `modifyDate` (the column is still `modify_date`), and `createDate` is new. Core now stamps both; clients that read or filter the field by name use the new name. Core never writes a FIELD audit detail for these two fields, so a settings edit no longer adds a detail for its modify date.
- **Settings and record versions.** The settings table opts out of core's optimistic record versions (`withRecordVersionField("")`). A table with a `MODIFY_DATE` field otherwise uses it as its record version, and clients send the modify date they read as `expectedVersion`. Core binds that value as a UTC wall clock, which the `timestamptz` column reads in the session's time zone, so in a JVM whose default zone is not UTC every such edit would be refused as a conflict. Edits are unconditional, as they were before this release; an `expectedVersion` sent for this table is ignored. A host `tableMetaDataCustomizer` should leave the opt-out in place.
- **Settings dates in a JVM that is not UTC.** For the same reason, the dates core stamps on the settings row are stored offset by the zone's UTC offset when the JVM's default zone is not UTC: `modify_date` on every edit, and `create_date` where the application rather than the script inserts the row. For `modify_date` this is not new: the settings customizer's stamp was bound the same way. The dates of the row the script seeds come from the database and are exact; the migration gives an existing row its `modify_date` as its `create_date`, whatever that holds.
- **Table customizer.** The write-once tables carry a `PRE_INSERT_RECORD` customizer (`WriteOnceDates`) that gives a row one time for both dates and binds it as the real instant. A host `tableMetaDataCustomizer` that sets its own pre-insert customizer on one of them replaces it. The dates are then still set, by core, but as two clock readings, and bound as a UTC wall clock: in a session whose time zone is not UTC both are stored offset by the zone's UTC offset (six hours under `America/Chicago` in winter). A host that needs its own pre-insert customizer there should call `WriteOnceDates` from it.
- **Memory and H2 hosts:** H2 hosts add the same two columns to the seven tables (one to the settings table); memory hosts do nothing.
