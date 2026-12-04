# Explicit offline integration guard upgrade

The integration feature recognizes exact guard1 and guard2 storage formats.
Opening a database, registering a workflow, starting/loading an operation or
enabling questions never upgrades its guard format. Schema10/11 and their
question commitments remain separate from guard versioning.

This checkpoint delivers offline installation and old-writer fencing. Full
family birth/interaction execution and private typed cleanup scope minting are
not yet available; those scopes currently refuse. Recovery remains disabled.
Installing guard2 does not grant a Vault capability or enable full profiles.

Stop every service/controller using the database. Create a new owner-only
directory with `acpflow-acp private-dir --path <absolute-new-directory>`, then run:

```text
acpflow-acp guard-upgrade --db <absolute-existing-database> --backup <absolute-new-protected-backup-file>
```

The operator command requires all flows terminal and controllers detached, with
authenticated cleanup facts, no Code episode/owner/reservation and no unreleased
terminal secret pin. Lock availability or balanced PID observations is not proof.
Current PID-only Agent observations cannot be mapped to authenticated native
closure and cause Busy, even if a same-node numeric PID matches a closed record.
Such databases remain preserved; automatic migration of live/quarantined or
unproven native work is unavailable. This is not a permanent waiver of the
required native recovery work.

The upgrade holds all operation and flow OS locks in stable order, creates a new
protected SQLite-consistent backup including WAL state, and compares complete
application tables with typed values and raw schema. It then acquires IMMEDIATE
and repeats closure/schema/identity and complete snapshot checks. Source changes
after backup refuse upgrade. The destination is never overwritten; partial
backup evidence remains after failure and needs a different new destination.

Schema authentication uses the frozen migrations and exact known trigger sets,
including schema11 variants. It recognizes the known LF/CRLF spellings outside
quoted SQL values/identifiers, preserving their original bytes in the database.
It does not accept arbitrary whitespace, columns, constraints or foreign tables.
Backup comparison always uses raw SQL/rows; authentication does not rewrite them.

Commit replaces only exact guard metadata and authority triggers. Existing event,
definition, envelope, catalog, question/answer and epoch bytes stay unchanged.
Guard2 installs a NULL-safe connection handshake on every application-table DML,
authenticated ancestry/lineage fences and the fixed complete typed-row cleanup
interfaces. An unimplemented/absent private scope refuses; no boolean or wire
request can create one. An old integration executable or its already-open Store
cannot write after upgrade because it lacks the required format2 functions.
Legacy schema9 binaries still refuse schema10/11; no old read compatibility is
promised. New capable connections retain the existing narrow outbox exemptions.

Repeating explicit upgrade on exact guard2 is an authenticated no-op and creates
no second backup. Unknown/mixed formats refuse without repair. Failure before
COMMIT rolls back the complete format change. After a lost acknowledgement,
inspect/repeat the explicit command to reconcile the committed format.

Rollback requires stopping all users and restoring the verified whole backup.
There is no in-place downgrade. After new work is admitted, restoring an old
backup would discard it: preserve that work and obtain a separate explicit
operator decision. The upgrade command never performs destructive restoration.
