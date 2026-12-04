# Decisions

Append-only. Newest at the bottom. To change a decision, add a new entry that
supersedes the old one, and note that in the old entry.

## D1: Work on branch development for onboarding (2026-12-04)

- **Decision:** All onboarding work for this repo happens on the `development` branch.
- **Alternatives:** Working on `main`, or a dedicated `onboarding` branch.
- **Why:** Decided by the human 2026-12-04. Keeps `main` matching what's released while agents add documentation and, later, tests and fixes. The human squash-merges into `main`.
- **Revisit if:** The human sets up a different branching model for this repo.
