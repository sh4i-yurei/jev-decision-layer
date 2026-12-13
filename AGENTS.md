# Jev decision layer work

Project note: [[Jev decision layer]]. Its Decisions and Facts sections hold the design this
repository builds, and each build's spec names the vault commit it was frozen at.

Read `ARCHITECTURE.md` before changing anything. It says what each piece does and what it must not
do.

Tests never call the live TypeSafe API, and nothing in this repository holds a key or a token. CI
runs the shared Python checks on every push. Mutation testing is skipped there because the
repository is private, so every build runs `mutmut run` locally and records `mutmut results` in its
proof.
