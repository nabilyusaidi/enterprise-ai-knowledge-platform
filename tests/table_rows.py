"""SQL that puts at least one row in every table, for the tests of the migrations and backups."""

# At least one row in each table of version 0011 that migration 0012 keeps. The tests of that
# migration need them as they are, so give a later version its own list when its tables differ.
ROWS = (
    "INSERT INTO connector_positions (source, instance, cursor) VALUES ('wazuh', 'lab', 'c-1')",
    "INSERT INTO jobs (kind, key, payload, max_attempts) VALUES ('sync', 'k', '{\"a\": 1}', 3)",
    "INSERT INTO action_cases (case_id, source, instance, action, approval, reason, citations,"
    " access_labels) VALUES ('case-1', 'wazuh', 'lab', 'open_ticket', 'before', 'why', '[]',"
    " '{soc}')",
    "INSERT INTO action_log (case_id, step, event, at, comment, status)"
    " VALUES ('case-1', 1, 'proposed', now(), '', 'waiting_for_approval')",
    "INSERT INTO records (source, instance, source_id, kind, title, access_label, fields,"
    " content_hash) VALUES ('wazuh', 'lab', 'r-1', 'alert', %(text)s, 'soc', '{\"level\": 5}',"
    " '\\x00ff')",
    "INSERT INTO saved_evidence (id, copy_json, copy_hash, source_hash, read_at)"
    " VALUES (gen_random_uuid(), %(text)s, sha256('copy'), sha256('source'), now())",
)
TABLES = tuple(sorted({statement.split()[2] for statement in ROWS}))
# For a database before migration 0012, which drops both tables: one runbook with its embedding,
# and one that still waits for it.
DOCUMENT_ROWS = (
    "INSERT INTO documents (source, instance, source_id, kind, title, access_label, updated_at,"
    " text, metadata, content_hash, chunks_hash, embedding_due_at)"
    " VALUES ('runbooks', 'repository', 'a.md', 'runbook', 'A', 'soc', now(), %(text)s, '{}',"
    " '\\x01', '\\x02', NULL),"
    " ('runbooks', 'repository', 'b.md', 'runbook', 'B', 'soc', now(), %(text)s, '{}',"
    " '\\x01', '\\x02', now())",
    "INSERT INTO chunks (document_id, passage, section, text, embedding, embedding_model,"
    " splitting_version) SELECT id, 0, 'A > B', 'x',"
    " ('[' || repeat('2.5,', 1023) || '-3]')::vector, 'model', '1'"
    " FROM documents WHERE source_id = 'a.md'",
    "INSERT INTO chunks (document_id, passage, text, splitting_version)"
    " SELECT id, 0, 'x', '1' FROM documents WHERE source_id = 'b.md'",
)
