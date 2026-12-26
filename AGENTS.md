# qbit-worm-audit

Level: Installed by others

## Before editing

Read [README.md](README.md) for setup and conventions on this branch.
Apply the existing project instructions in [CLAUDE-NOTES.md](CLAUDE-NOTES.md).
Edit the notes when project rules change. Keep `CLAUDE.md` as the single `@AGENTS.md` import.

## Where to work

Start in `src/`. Check dependencies and build plugins in `pom.xml`.
Review `docs/` when changing public behavior or configuration.
Check downstream compatibility before changing a public interface or a managed dependency.

## Checks

Check active profiles in `pom.xml` and use the test procedure for the affected module.
Run `git diff --check` and report failed or skipped checks, including any missing prerequisites.

## Differences

This branch has no root Maven wrapper. Check its Maven and JDK requirements before building.
