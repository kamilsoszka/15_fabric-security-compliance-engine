# Contributing

1. Create a feature branch from `main` (do not push directly when branch protection is enabled).
2. Keep Python changes compliant with Ruff and unit-tested:

       pip install pytest ruff
       ruff check src tests scripts
       ruff format --check src tests scripts
       pytest -v

3. Open a Pull Request targeting `main` and ensure the `build` CI check passes before merging.
