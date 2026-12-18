# Contributing

Thanks for your interest. This is a defensive, synthetic-data-first project:
contributions must not add real incident data, credentials, or offensive
tooling.

## Development setup

```bash
python -m venv .venv
# macOS / Linux
source .venv/bin/activate
# Windows (PowerShell)
.venv\Scripts\Activate.ps1

pip install -r requirements.txt pytest
```

Run the tests from the repository root:

```bash
# macOS / Linux
PYTHONPATH=src python -m pytest -q
# Windows (PowerShell)
$env:PYTHONPATH = "src"; python -m pytest -q
```

The end-to-end test trains its own models into a temporary directory, so a
fresh clone passes without any pre-trained artifacts.

## Pull requests

- Keep changes small and reviewable, with a test for new behaviour.
- CI runs on Windows, Linux, and macOS (Python 3.11 and 3.12); all three
  must pass.
- State plainly in the pull request what was verified and on which platform.
