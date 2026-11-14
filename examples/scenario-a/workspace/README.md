# Scenario A demonstration workspace

This is a disposable demonstration project. It needs no dependencies, build, or shell commands.

The supported task is to create `greeting.txt` in this directory, encoded as UTF-8,
with exactly `Hello, ACPFlow!` followed by one newline. A precise request must state
the target file, its content, and an observable acceptance condition. Reject vague
requests that omit these details; do not invent requirements or ask a human.

The checker must only read files. The developer may use file tools to write the
requested file and a `dev.done` marker containing `completed`. Before repeating a
write, inspect the marker and target file. All files stay in this workspace.
