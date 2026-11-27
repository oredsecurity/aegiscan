# Contributing to AegiScan

Thank you for helping strengthen **AegiScan by ORED Security**!

## Development Setup

### Backend (Python 3.11–3.13)
```bash
uv venv --python 3.12 .venv
# Core Apache-2.0 dependencies + test suite
uv pip install --python .venv/Scripts/python.exe -e ".[dev]"

# Optional isolated Unicorn CPU emulator extra (GPLv2-only optional plugin)
uv pip install --python .venv/Scripts/python.exe -e ".[emulator]"

# Run the full test suite
pytest -p no:faulthandler -vv
```

### Frontend (React + TypeScript + Tailwind)
```bash
cd frontend
pnpm install
pnpm run build
```

## Contribution Guidelines

1. **Zero Real Malware in Tests:** Never commit real malware samples or verbatim EICAR strings to the repository. Build synthetic structural fixtures dynamically inside `tests/fixtures_generator.py` in `tmp_path`.
2. **Preserve Read-Only & Offline Invariants:** Every analyzer must open target files read-only, bound memory/CPU consumption against adversarial inputs, and make zero network requests unless explicitly opted in by the user.
3. **Low False-Positive Standards for Rules:** Built-in YARA-X rules (`rules/*.yar`) and Mandiant `capa` rules (`rules/capa/*.yml`) must include MITRE ATT&CK metadata, compile cleanly under `yara-x`, and avoid triggering on standard OS binaries (e.g. `notepad.exe`).
4. **Licensing:** By submitting a Pull Request, you agree that your contribution is licensed under the [Apache License 2.0](LICENSE).
