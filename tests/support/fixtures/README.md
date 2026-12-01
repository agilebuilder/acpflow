# Legacy schema007 text fixtures

These are controlled, non-secret runs produced by a closed 1.3 CLI and its
paired worker. The exact executable hashes are recorded in each JSON file.
`terminal` contains a real completed Code execution; `pending` contains a real
approval wait before its Code node starts. Neither came from a current database
with its version marker lowered.

Only the workspace column is exported as `__LEGACY_WORKSPACE__`. The test-only
importer creates the original schema001–007, transplants that workspace, then
recalculates the Start content fingerprint, chain links and flow anchors. It
does this before capturing the migration baseline. Other frozen definitions,
node inputs, envelopes, ledger/control records and row bytes remain original.
This is a documented path transplant, not a claim that the imported file is
byte-identical to the source SQLite file.

`legacy_schema7.rs` also reconstructs pending old instances directly from the
old FrozenDefinition field layout. A separate test compares its frozen bytes
and Start payload/fingerprint with the real CLI fixture. Existing provider,
revision, output and approval assertions run on these old instances.

Public CI needs no historical binary, private checkout, keyring or SQLite
artifact. Regenerating these files requires a separately verified old producer;
do not replace them with output from a newer producer or rewrite a failed oracle.
