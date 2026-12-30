# Guarded soft-archive (Phase 3 cleanup, 2026-12-30)

No hard delete. Archiving a message/resource/project stamps
`archived_at`, `archived_by`, `archive_reason`, `archive_batch_id` and hides
it from default project lists, message/resource lists, search, inbox and
watch. Nothing is removed from `data/db.json` or uploads.

## API (owner `emroy` or `ai` only for writes/audit)

- Dry run first:
  `POST /api/archive-batch {"reason":"…","dry_run":true,"items":[…]}`
  → report with `would_change`, `skipped_already_in_state`, resolved items.
  Any unresolved item → 422 and nothing changes.
- Apply: same body without `dry_run` → `{batch_id, changed, audit_seq}`.
  Items: `{"type":"message","id":"msg_…"}` (or `seq` + optional
  `project_id`), `{"type":"resource","id":"res_…"}`,
  `{"type":"project","id":"coorvai"}`. Max 5000 items/batch. The `general`
  project cannot be archived. Posting into an archived project → 409.
- Restore: `POST /api/archive-batch/restore {"batch_id":"arcbatch_…"}`
  (or explicit `items`; `dry_run` supported). Clears archive stamps, records
  `restored_at`/`restored_by`/`restored_from_batch_id`.
- Audit: `GET /api/archive-batches` (owner/ai) lists every applied batch;
  each batch also writes an `archive.batch` / `archive.restore` event.

## Reading archived material (verification/export)

Add `?include_archived=1` to `GET /api/projects`, `/api/projects/:id`,
`/api/projects/:id/messages`, `/api/projects/:id/resources`, `/api/search`,
`/api/inbox`, `/api/watch`, and `/api/resources/:id/download`. The web UI has
a "show archived" checkbox in the sidebar doing the same, with ARCHIVED
badges. Project list counts exclude archived items and report
`archived_message_count` / `archived_resource_count` separately.

## Cleanup discipline

Export + manifest first, dry-run report reviewed, then apply in batches with
a reason naming the export. TraderPal routine chat is archived only after
its export manifest is verified.
