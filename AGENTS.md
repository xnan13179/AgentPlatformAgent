# Server boundaries

- Work on the existing feature branch. Do not change main or push without authorization.
- This development service executes synthetic demo steps only; never run network probes in tests.
- API and worker are independent processes. The database owns task state and event order.
- Use atomic version checks for all changes. Requests with the same idempotency key cannot have different bodies.
- Skipped, reused and manually reported steps are distinct from completed demo steps. None proves a real security finding.
- Keep tokens, local databases and imported evidence out of Git.
- Run pytest and export_contracts.py after changing contracts. Coordinate client contract snapshots explicitly.
