ALTER TABLE node_instances ADD COLUMN progress_snapshot TEXT CHECK(progress_snapshot IS NULL OR json_valid(progress_snapshot));
PRAGMA user_version=2;
