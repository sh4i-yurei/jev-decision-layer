# Jev decision layer work

Project note: [[Jev decision layer]]. Its Decisions and Facts sections hold the design this
repository builds, and each build's spec names the vault commit it was frozen at.

Read `ARCHITECTURE.md` before changing anything. It says what each piece does and what it must not
do.

Tests never call the live TypeSafe API, and nothing in this repository holds a key or a token. CI
runs the shared Python checks on every push, including mutation. A builder does not run mutation on
the laptop (Workflow upkeep decision 105). Every mutant CI leaves alive is explained in
`.mutation-survivors.yml`.
