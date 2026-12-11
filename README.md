# FileSentinel

FileSentinel is a local-first file integrity monitoring web app built with Django. It helps you create trusted baselines of files and folders, then scan them later to detect **added**, **modified**, **missing**, or **unreadable** files.

It is designed for learning and for monitoring files you own or are authorized to monitor.

> **Important:** FileSentinel detects content changes by comparing cryptographic hashes. A hash change means the content is different. It does **not** prove a file is safe, clean, or malware-free.

## Features

- **Profiles**: Create multiple monitoring profiles with one or more scan roots (files or folders).
- **Configurable scans**: SHA-256 or SHA-512 hashing, exclusion glob patterns, max file size limit, hidden-file toggle, and an optional fast-scan mode.
- **Baseline workflow**: Run an initial baseline scan, save it as a named baseline, and compare later scans against the current (or selected) baseline.
- **Change detection**: Reports files as Added, Modified, Missing, Unchanged, or Unreadable/skipped.
- **Scan details**: Start/end time, duration, processed/total counts, total bytes scanned, and per-file errors.
- **Progress & cancel**: Background scans show live progress (JS-enhanced) and can be cancelled safely; the page also works with manual refresh when JavaScript is disabled.
- **History & dashboard**: Dashboard with profile summaries and recent activity; per-profile scan history and baseline management.
- **Search/filter/report**: Searchable, filterable, sortable, paginated scan results; per-file comparison view.
- **Export/import**: Export baselines and scan reports as JSON; export scan results as CSV; import baseline manifests with validation.
- **CLI/scheduling support**: Django management command for terminal scans and OS scheduler integration.
- **Safety defaults**: Localhost bind instructions, allowed-root validation, path traversal protection, CSRF protection, no file-content storage, no external network calls.

## Requirements

- Python 3.11+ (tested with Python 3.12)
- pip
- No Docker required

Dependencies are listed in 
equirements.txt (Django 5.2.x).

## Quick start

### 1. Create and activate a virtual environment

**Windows (PowerShell):**
`powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
`

**Windows (Command Prompt):**
`at
py -3.12 -m venv .venv
.venv\Scripts\activate.bat
python -m pip install --upgrade pip
pip install -r requirements.txt
`

**macOS / Linux:**
`ash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
`

### 2. Configure environment (optional)

Copy .env.example to .env and adjust as needed, or set environment variables in your shell.

The most important setting is FILESENTINEL_ALLOWED_ROOTS: a comma-separated list of absolute paths that scans are allowed to access. By default, FileSentinel allows the current user's home directory.

Examples:

`powershell
# Windows PowerShell
="C:\Users\you\Documents;C:\Projects"
`

`ash
# macOS/Linux
export FILESENTINEL_ALLOWED_ROOTS="/Users/you/Documents,/Users/you/Projects"
`

If you use a .env file, load it using your shell/launcher of choice (FileSentinel reads standard environment variables).

### 3. Initialize the database

`ash
python manage.py migrate
`

### 4. Run the development server (localhost)

**Windows / macOS / Linux:**
`ash
python manage.py runserver 127.0.0.1:8000
`

Then open http://127.0.0.1:8000/

> Bind to 127.0.0.1 (localhost) for local use. Do not expose the development server to untrusted networks.

## Usage

### Main workflow

1. **Create a profile**: name it, add one or more absolute scan roots, and choose options (hash algorithm, exclusions, max file size).
2. **Run a baseline scan**: select ?Create or update baseline? and start the scan. The saved baseline becomes the trusted snapshot.
3. **Change files** (or wait for changes).
4. **Run a comparison scan**: compare against the current baseline.
5. **Review results**: inspect added/modified/missing/unreadable files, view per-file details, and export reports.

### Scan options

- **Hash algorithm**: SHA-256 (default) or SHA-512. The algorithm is recorded with each baseline and scan.
- **Exclusion patterns**: glob patterns (one per line), e.g. *.tmp, *.log, **/.git/**, **/node_modules/**.
- **Max file size (MB)**: files larger than the limit are skipped and reported.
- **Include hidden files**: on by default.
- **Follow symlinks**: off by default. When off, symlinks are skipped. When on, FileSentinel only reads symlink targets that resolve inside the configured scan root; symlinks pointing outside roots are never followed.
- **Fast scan (optional)**: skips re-hashing when a file?s size and modification time match the baseline. This is faster but can miss a rare content change that preserves both size and mtime. Default is off; hash comparison is the authoritative check when hashing runs.

### Baselines and reports

- Each profile can have multiple baselines. You can label baselines, add notes, set a current baseline, delete old baselines, and export/import manifests.
- Scan history is kept per profile.
- Export scan report as JSON or CSV from the scan detail page.
- Export a baseline manifest as JSON from the profile page.

### Importing a baseline manifest

- Import uses JSON manifests exported by FileSentinel.
- The manifest is validated before use (format/version, required fields, hash format, relative-path safety).
- Manifest entry root paths must be inside the profile?s configured roots and inside FILESENTINEL_ALLOWED_ROOTS.
- Unsafe paths (absolute paths, .. traversal, invalid roots) are rejected.

## Running scans from the terminal

The management command runs a scan synchronously (good for schedulers):

`ash
python manage.py run_scan --profile 1
python manage.py run_scan --profile-name "Documents"
python manage.py run_scan --profile-name "Documents" --baseline --baseline-name "Nightly baseline" --make-current
`

Options:

- --profile <id> or --profile-name <name> (required)
- --baseline create a new baseline from the scan
- --baseline-name "..." name for the baseline
- --make-current mark the new baseline as current
- --notes "..." attach a note

## Scheduling recurring scans (no Docker)

FileSentinel does **not** run an always-on scheduler inside the web app. For reliable recurring scans, use your OS scheduler to run the management command.

### Windows Task Scheduler

1. Open Task Scheduler and create a task.
2. Set the trigger (e.g., daily).
3. Action: **Start a program**.
   - Program/script: C:\path\to\project\.venv\Scripts\python.exe
   - Arguments: manage.py run_scan --profile-name "Documents"
   - Start in: C:\path\to\project
4. Ensure the task runs with an account that has permission to read the monitored files.

### macOS / Linux cron

Edit crontab:

`ash
crontab -e
`

Example (daily at 2:30 AM):

`cron
30 2 * * * cd /path/to/project && /path/to/project/.venv/bin/python manage.py run_scan --profile-name "Documents" >> /path/to/project/scan.log 2>&1
`

### Notes about in-app scans

- Scans started from the web UI run in a background thread in the web server process and report progress in the database.
- This is convenient for local use, but it is not a durable job queue. If the server process stops/restarts, a running scan may be interrupted and left in a non-final state.
- For scheduled/critical runs, prefer the management command via OS scheduler.

## Backup and restore

FileSentinel stores profile/baseline/scan metadata in db.sqlite3.

To back up:
- Stop the server (recommended).
- Copy db.sqlite3 (and any exported manifest/report files you keep).

To restore:
- Place the backed-up db.sqlite3 in the project directory.
- Run python manage.py migrate (safe if already up to date).
- Start the server.

You can also export baselines as JSON manifests for portable, inspectable backups.

## Security and limitations

### Security notes

- **Local single-user by default.** Run on 127.0.0.1 and do not expose to untrusted networks.
- **Allowed roots.** Scan roots must be absolute paths and must be inside FILESENTINEL_ALLOWED_ROOTS. Requests cannot make the app scan arbitrary filesystem paths outside allowed roots.
- **Path traversal protection.** Manifest imports validate relative paths and reject absolute/.. escapes.
- **Symlink safety.** FileSentinel does not follow symlinked directories during inventory. Symlink files are skipped by default; if enabled, targets outside the configured root are never followed/read.
- **No file contents stored.** Only hashes and metadata (path, size, mtime) are stored. No file contents are uploaded or sent over the network.
- **No external network calls.** The app does not transmit scan data.
- **CSRF and ORM safety.** Django CSRF protection is enabled; database access uses the ORM/parameterized queries.
- **Secrets.** Do not commit real secrets. Use environment variables for DJANGO_SECRET_KEY in any non-local deployment.

### Limitations

- **Not malware detection.** Hashes detect changes only.
- **Baseline trust.** A baseline stored on the same machine as monitored files can be altered by an attacker with sufficient access. For stronger assurance, keep exported manifests/backups offline or on a trusted system.
- **Local dev server.** Django?s development server is for local use. For any non-local deployment, use a production-grade server and review Django deployment security settings (DEBUG=0, secret key, HTTPS, host settings). This project does not configure a production deployment.
- **Scan interruption.** If the process is killed during a web-started scan, the scan may remain marked running. Use the management command for scheduled runs.
- **Fast scan tradeoff.** Fast scan skips hashing when size+mtime are unchanged; this can miss content changes that preserve both. Default is off.
- **Metadata timestamps.** Modification times are informational and may change for non-content reasons; integrity decisions are based on hashes.
- **Permissions.** Files the current user cannot read are reported as unreadable/skipped.

## Running tests

`ash
python manage.py test
`

## Project structure

- ilesentinel/ ? Django project settings/URLs
- monitor/ ? main app (models, views, forms, services, templates, static files)
- monitor/services/scanner.py ? scanning/hashing/comparison logic
- monitor/services/manifest.py ? baseline manifest export/import validation
- monitor/management/commands/run_scan.py ? CLI scan command
- monitor/tests/ ? automated tests

## Development notes

- Database: SQLite (db.sqlite3) by default.
- Static assets are served by Django in development.
- The UI uses Django templates and small vanilla JS progressive enhancement (progress polling/confirm dialogs). Core pages remain usable without JS.
