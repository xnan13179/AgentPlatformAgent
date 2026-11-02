# Agent engineering boundaries

- Keep domain rules, collection tools, Responses transport, orchestration, storage and HTTP separate.
- Tools return evidence; model text cannot create verified findings or change approved scan scope.
- `.local/` contains secrets and collected data. Never commit it, virtual environments or binaries.
- Ordinary tests inject synthetic collectors and model replies. Do not probe real hosts in tests.
- Keep existing evidence on cancellation, recovery, partial failure and model failure.
- Run `.venv/Scripts/python.exe -m unittest discover -s tests -v`.
