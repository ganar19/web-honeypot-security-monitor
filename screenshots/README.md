# Screenshots

This folder is intentionally kept (with a placeholder) so the structure
matches the project report. Drop your captured screenshots here once you
run the project locally.

Suggested shots for the report:

1. `01_login.png` — the fake admin portal landing page
2. `02_login_error.png` — error message after a failed login attempt
3. `03_dashboard_empty.png` — dashboard right after starting the honeypot
4. `04_dashboard_full.png` — dashboard after running `tools/simulate_attacks.sh`
5. `05_sqli_table.png` — close-up of the recent-attacks table showing SQLi
6. `06_csv_export.png` — the exported CSV opened in LibreOffice / Excel
7. `07_terminal_log.png` — `tail -f logs/attacks.log` during an attack burst

Note: PNGs are gitignored by default in this repo, so adding screenshots
locally won't pollute the repo until you decide to commit them on purpose
(remove the line in `.gitignore` if you want them tracked).
