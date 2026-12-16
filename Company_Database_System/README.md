# Company-1 Database Management System
https://sqlproject-priya.streamlit.app/
A Streamlit front end for the supplied SQLite `Company.db3` database.

## Included
- Login and registration (passwords stored as salted PBKDF2-HMAC-SHA256 hashes)
- Six-table browser with search and CSV export
- Read-only SQL query editor and CSV result export
- Database structure and foreign-key viewer
- Reports and analytics
- Per-user query history
- IPEC Solutions logo and purple corporate theme

## Windows setup
1. Install Python 3.10 or later from https://www.python.org/downloads/ and enable **Add Python to PATH**.
2. Extract the ZIP file.
3. Open Command Prompt in the extracted `Company_Database_System` folder.
4. Run: `py -m venv .venv`
5. Activate: `.venv\\Scripts\\activate`
6. Install packages: `python -m pip install -r requirements.txt`
7. Start: `streamlit run app.py`
8. Open the local URL shown in the terminal (usually http://localhost:8501).
9. Select **New user registration**, create an account, then sign in.

## Database
The supplied `Company.db3` is included in the project folder. The application adds two application-support tables to this same database:
- `APP_USERS`
- `APP_QUERY_HISTORY`

Your six original company tables and their records are retained. Keep a backup before making any manual database changes. If the database is opened in DB Browser for SQLite while the app is running, avoid simultaneous edits.

## SQL safety
The query editor is intentionally read-only. It accepts a single SELECT or read-only WITH query and blocks database-changing statements. This protects the original company records from accidental modification.

## Important
This is a local demonstration application, not a production internet-facing authentication service. For deployment on a shared server, add HTTPS, account lockout/rate limiting, admin provisioning, backups, and stronger operational controls.
