# ADR 0015 — Bounded transactional Runbooks attachments

Accepted for 0.2. The baseline reserved a persistent attachment volume and
optional S3. For small immutable document attachments, PostgreSQL bytea keeps
content, permissions, backup and lifecycle together without a filesystem/DB
two-phase commit. Cap at 10 MiB/file and 50 MiB/document (100 files); document
storage and database growth must be monitored. Read authorization inherits the
document collection. Keep the existing volume reserved for a future larger-file
storage adapter with durable cleanup. Do not cascade deletion to external
systems. The document-owned immutable attachment FK is deliberately cascading
only within that document; purge is explicit and transactional. Attachment
rows remain through revision restore and reassignment. See docs/runbooks.md
for API and security limitations.
