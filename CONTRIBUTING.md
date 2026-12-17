# Contributing to PassGuard

Thank you for helping improve PassGuard!

## Development Workflow

1. **Fork & Clone** the repository:
   ```bash
   git clone https://github.com/<your-username>/passguard.git
   cd passguard
   ```
2. **Create a virtual environment** and install dependencies:
   ```bash
   python -m venv .venv
   # Linux/macOS: source .venv/bin/activate
   # Windows PowerShell: .venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```
3. **Create a feature branch**:
   ```bash
   git checkout -b feat/your-improvement
   ```
4. **Verify quality gates** before opening a pull request:
   ```bash
   ruff check src tests scripts
   bandit -r src -q
   pytest
   ```
5. **Commit cleanly** using Conventional Commits (`feat:`, `fix:`, `docs:`, `test:`, `chore:`).

## Security Guidelines for Contributors

- Never add logging statements that print request bodies or candidate passwords.
- Never commit `.env` files, real breach dumps, or third-party proprietary wordlists.
- Avoid `innerHTML` in `web/app.js`; construct DOM nodes safely with `textContent`.
