# Server boundaries

- Work on the existing feature branch. Do not change main or push without authorization.
- Demo steps remain synthetic. TCP collection requires explicit task scope and the server allowlist; never run real network probes in ordinary tests. Use injected probe adapters and HTTP mocks.
- API and worker are independent processes. The database owns task state and event order.
- Use atomic version checks for all changes. Requests with the same idempotency key cannot have different bodies.
- Skipped, reused and manually reported steps are distinct from completed demo steps. None proves a real security finding.
- Keep tokens, local databases and imported evidence out of Git.
- Run pytest and export_contracts.py after changing contracts. Coordinate client contract snapshots explicitly.
