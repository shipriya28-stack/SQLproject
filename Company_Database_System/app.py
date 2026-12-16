
import streamlit as st
import pandas as pd
import sqlite3
import hashlib
import hmac
import secrets
import re
from pathlib import Path
from datetime import datetime
import plotly.express as px

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "Company.db3"
LOGO_PATH = BASE_DIR / "assets_logo.webp"

st.set_page_config(page_title="Company-1 | IPEC Solutions", page_icon="🏢", layout="wide", initial_sidebar_state="expanded")

PURPLE = "#5B35A5"
DARK = "#29184D"
LAVENDER = "#F2EDFA"
TEAL = "#159D9A"

def get_conn():
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.execute("PRAGMA foreign_keys = ON")
    return conn

def initialize_app_tables():
    with get_conn() as con:
        con.execute("""CREATE TABLE IF NOT EXISTS APP_USERS (
            User_ID TEXT PRIMARY KEY COLLATE NOCASE,
            Password_Salt TEXT NOT NULL,
            Password_Hash TEXT NOT NULL,
            Created_At TEXT NOT NULL
        )""")
        con.execute("""CREATE TABLE IF NOT EXISTS APP_QUERY_HISTORY (
            History_ID INTEGER PRIMARY KEY AUTOINCREMENT,
            User_ID TEXT NOT NULL,
            Query_Text TEXT NOT NULL,
            Executed_At TEXT NOT NULL,
            Rows_Returned INTEGER
        )""")
        con.commit()

def hash_password(password, salt=None):
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), 310000).hex()
    return salt, digest

def register_user(user_id, password):
    salt, digest = hash_password(password)
    try:
        with get_conn() as con:
            con.execute("INSERT INTO APP_USERS(User_ID, Password_Salt, Password_Hash, Created_At) VALUES (?, ?, ?, ?)",
                        (user_id.strip(), salt, digest, datetime.now().isoformat(timespec="seconds")))
            con.commit()
        return True, "Account created. You can now log in."
    except sqlite3.IntegrityError:
        return False, "That User ID already exists. Please choose another."

def verify_user(user_id, password):
    with get_conn() as con:
        row = con.execute("SELECT Password_Salt, Password_Hash FROM APP_USERS WHERE User_ID = ? COLLATE NOCASE",
                          (user_id.strip(),)).fetchone()
    if not row:
        return False
    salt, expected = row
    _, actual = hash_password(password, salt)
    return hmac.compare_digest(actual, expected)

def get_tables():
    with get_conn() as con:
        return [r[0] for r in con.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE 'APP_%' ORDER BY name"
        ).fetchall()]

def read_table(table):
    allowed = get_tables()
    if table not in allowed:
        raise ValueError("Unknown table.")
    with get_conn() as con:
        return pd.read_sql_query(f'SELECT * FROM "{table}"', con)

def table_info(table):
    with get_conn() as con:
        return con.execute(f'PRAGMA table_info("{table}")').fetchall()

def safe_select_query(query):
    q = query.strip()
    if not q:
        return False, "Please enter a SQL query."
    # Permit one read-only SELECT or WITH statement only.
    if ";" in q.rstrip(";"):
        return False, "Only one SQL statement can be executed at a time."
    cleaned = re.sub(r"/\*.*?\*/|--[^\n]*", " ", q, flags=re.S)
    first = re.match(r"\s*([A-Za-z]+)", cleaned)
    if not first or first.group(1).upper() not in ("SELECT", "WITH"):
        return False, "For safety, the SQL editor accepts read-only SELECT queries and read-only WITH queries only."
    blocked = r"\b(INSERT|UPDATE|DELETE|REPLACE|CREATE|DROP|ALTER|ATTACH|DETACH|PRAGMA|VACUUM|REINDEX|ANALYZE|BEGIN|COMMIT|ROLLBACK|SAVEPOINT|RELEASE)\b"
    if re.search(blocked, cleaned, flags=re.I):
        return False, "This query contains a database-changing or administrative command and was blocked."
    return True, q

def execute_query(query):
    ok, message = safe_select_query(query)
    if not ok:
        raise ValueError(message)
    # SQLite authorizer provides a second layer of read-only protection.
    con = get_conn()
    denied = {sqlite3.SQLITE_INSERT, sqlite3.SQLITE_UPDATE, sqlite3.SQLITE_DELETE,
              sqlite3.SQLITE_CREATE_INDEX, sqlite3.SQLITE_CREATE_TABLE, sqlite3.SQLITE_CREATE_TEMP_INDEX,
              sqlite3.SQLITE_CREATE_TEMP_TABLE, sqlite3.SQLITE_CREATE_TEMP_TRIGGER, sqlite3.SQLITE_CREATE_TEMP_VIEW,
              sqlite3.SQLITE_CREATE_TRIGGER, sqlite3.SQLITE_CREATE_VIEW, sqlite3.SQLITE_DROP_INDEX,
              sqlite3.SQLITE_DROP_TABLE, sqlite3.SQLITE_DROP_TEMP_INDEX, sqlite3.SQLITE_DROP_TEMP_TABLE,
              sqlite3.SQLITE_DROP_TEMP_TRIGGER, sqlite3.SQLITE_DROP_TEMP_VIEW, sqlite3.SQLITE_DROP_TRIGGER,
              sqlite3.SQLITE_DROP_VIEW, sqlite3.SQLITE_ALTER_TABLE, sqlite3.SQLITE_ATTACH, sqlite3.SQLITE_DETACH}
    def authorizer(action, arg1, arg2, dbname, source):
        if action in denied:
            return sqlite3.SQLITE_DENY
        return sqlite3.SQLITE_OK
    con.set_authorizer(authorizer)
    try:
        df = pd.read_sql_query(query, con)
        return df
    finally:
        con.close()

def log_query(user, query, rows):
    with get_conn() as con:
        con.execute("INSERT INTO APP_QUERY_HISTORY(User_ID, Query_Text, Executed_At, Rows_Returned) VALUES (?, ?, ?, ?)",
                    (user, query, datetime.now().isoformat(timespec="seconds"), rows))
        con.commit()

def style():
    st.markdown(f"""
    <style>
    :root {{ --primary-color: {PURPLE}; }}
    .stApp {{ background: #FAF9FD; }}
    [data-testid="stSidebar"] {{ background: linear-gradient(180deg, #29184D 0%, #432675 100%); }}
    [data-testid="stSidebar"] * {{ color: #FFFFFF !important; }}
    .block-container {{ padding-top: 1.2rem; }}
    .hero {{ background: linear-gradient(105deg, #29184D 0%, #6542A8 70%, #8061C3 100%); color: white;
             border-radius: 18px; padding: 20px 24px; margin-bottom: 18px; }}
    .hero small {{ color: #E7DFFC; }}
    .metric-card {{ background: white; border: 1px solid #E8E1F2; border-radius: 14px; padding: 16px; }}
    div.stButton > button[kind="primary"] {{ background: {PURPLE}; border-color: {PURPLE}; }}
    div.stButton > button {{ border-radius: 9px; }}
    .stTabs [data-baseweb="tab-list"] {{ gap: 10px; }}
    </style>
    """, unsafe_allow_html=True)

def header():
    left, right = st.columns([1.15, 2.8], vertical_alignment="center")
    with left:
        if LOGO_PATH.exists():
            st.image(str(LOGO_PATH), width=220)
        else:
            st.markdown("## IPEC SOLUTIONS")
    with right:
        st.markdown("""
        <div style="text-align:right; line-height:1.45">
        <div style="font-size:20px;font-weight:750;color:#35205D">Developed by PRIYA</div>
        <div style="font-size:13px;color:#655A76;font-weight:650">DATA ANALYST CUM DEVELOPER</div>
        <div style="font-size:13px;color:#655A76">IPEC SOLUTIONS PVT. LTD. · BANGALORE</div>
        </div>
        """, unsafe_allow_html=True)
    st.divider()

def login_screen():
    style()
    st.markdown("<br>", unsafe_allow_html=True)
    left, right = st.columns([1.1, 1], gap="large")
    with left:
        st.markdown(f"""
        <div class="hero" style="min-height:330px;padding:34px">
        <div style="font-size:13px;letter-spacing:2px;color:#E7DFFC">IPEC SOLUTIONS · BANGALORE</div>
        <h1 style="font-size:38px;margin:18px 0 8px;color:white">Company-1<br>Database Portal</h1>
        <p style="font-size:16px;color:#F0EAFE">A secure workspace to explore employee, department and project information.</p>
        <div style="margin-top:45px;color:#E7DFFC;font-size:13px">SQL · DATA EXPLORATION · REPORTING</div>
        </div>
        """, unsafe_allow_html=True)
    with right:
        st.markdown("### Welcome")
        st.caption("Sign in to continue or create a new account.")
        login_tab, register_tab = st.tabs(["Existing user", "New user registration"])
        with login_tab:
            with st.form("login_form"):
                uid = st.text_input("User ID")
                pwd = st.text_input("Password", type="password")
                submitted = st.form_submit_button("Login", type="primary", use_container_width=True)
            if submitted:
                if verify_user(uid, pwd):
                    st.session_state.authenticated = True
                    st.session_state.user = uid.strip()
                    st.rerun()
                else:
                    st.error("Invalid login details. Please enter the correct User ID and password.")
        with register_tab:
            with st.form("register_form", clear_on_submit=True):
                new_uid = st.text_input("Choose User ID")
                new_pwd = st.text_input("Create password", type="password")
                confirm = st.text_input("Confirm password", type="password")
                reg = st.form_submit_button("Create account", type="primary", use_container_width=True)
            if reg:
                if not new_uid.strip() or not new_pwd:
                    st.warning("Please complete all fields.")
                elif len(new_pwd) < 8:
                    st.warning("Password must contain at least 8 characters.")
                elif new_pwd != confirm:
                    st.error("Passwords do not match.")
                else:
                    ok, msg = register_user(new_uid, new_pwd)
                    (st.success if ok else st.error)(msg)

def main_app():
    style()
    tables = get_tables()
    with st.sidebar:
        st.markdown("## 🏢 COMPANY-1")
        st.caption("DATABASE MANAGEMENT SYSTEM")
        st.divider()
        page = st.radio("NAVIGATION", ["Home Dashboard", "View Tables", "Query Database",
                                      "Database Structure", "Reports & Analytics", "Query History", "About Project"])
        st.divider()
        st.caption(f"Signed in as **{st.session_state.user}**")
        if st.button("Log out", use_container_width=True):
            st.session_state.authenticated = False
            st.session_state.user = ""
            st.rerun()

    header()
    st.markdown(f'<div class="hero"><div style="font-size:12px;letter-spacing:1.5px;color:#E7DFFC">COMPANY DATABASE PORTAL</div><h2 style="color:white;margin:6px 0"> {page} </h2><small>Explore and analyze your Company-1 SQLite database</small></div>', unsafe_allow_html=True)

    if page == "Home Dashboard":
        counts = {}
        for t in tables:
            try: counts[t] = len(read_table(t))
            except Exception: counts[t] = 0
        preferred = [("EMPLOYEE","Employees"),("DEPARTMENT","Departments"),("PROJECT","Projects"),("WORKS_ON","Work assignments"),("DEPENDENT","Dependents"),("DEPT_LOCATIONS","Department locations")]
        cols = st.columns(3)
        for i,(t,label) in enumerate(preferred):
            with cols[i%3]:
                st.markdown(f'<div class="metric-card"><div style="color:#746A83;font-size:13px">{label}</div><div style="font-size:30px;font-weight:750;color:{DARK}">{counts.get(t,0):,}</div></div>', unsafe_allow_html=True)
        st.write("")
        c1,c2 = st.columns(2)
        if "DEPARTMENT" in tables:
            dept = read_table("DEPARTMENT")
            with c1:
                st.subheader("Departments")
                st.dataframe(dept, use_container_width=True, hide_index=True)
        if "PROJECT" in tables:
            proj = read_table("PROJECT")
            with c2:
                st.subheader("Projects by department")
                st.dataframe(proj, use_container_width=True, hide_index=True)
        st.info("Use the navigation menu to browse tables, run read-only SQL queries, and export results.")

    elif page == "View Tables":
        st.subheader("Browse database tables")
        if not tables:
            st.warning("No company tables were found.")
        else:
            selected = st.selectbox("Select a table", tables, key="table_choice")
            if st.session_state.get("table_hidden", False):
                st.info(f"{selected} is cleared from the view. The database records are unchanged.")
                if st.button("Display selected table", type="primary"):
                    st.session_state.table_hidden = False
                    st.rerun()
            else:
                df = read_table(selected)
                m1,m2 = st.columns(2)
                m1.metric("Total records", f"{len(df):,}")
                m2.metric("Total columns", f"{len(df.columns):,}")
                search = st.text_input("Search within displayed table", placeholder="Enter a value to filter rows...")
                view_df = df
                if search:
                    mask = df.astype(str).apply(lambda col: col.str.contains(search, case=False, na=False)).any(axis=1)
                    view_df = df[mask]
                st.dataframe(view_df, use_container_width=True, hide_index=True, height=420)
                st.caption(f"Showing {len(view_df):,} of {len(df):,} records.")
                a,b = st.columns([1,1])
                with a:
                    st.download_button("⬇ Download full table as CSV", df.to_csv(index=False).encode("utf-8-sig"),
                                       file_name=f"{selected.lower()}.csv", mime="text/csv", use_container_width=True)
                with b:
                    if st.button("Clear table from view", use_container_width=True):
                        st.session_state.table_hidden = True
                        st.rerun()

    elif page == "Query Database":
        st.subheader("SQL query editor")
        st.caption("Read-only mode: SELECT and read-only WITH queries are allowed. Database-changing commands are blocked.")
        examples = {
            "Choose an example...": "",
            "All employees": "SELECT * FROM EMPLOYEE;",
            "Employees earning above 30000": "SELECT Fname, Lname, Salary FROM EMPLOYEE WHERE Salary > 30000;",
            "Employee count by department": "SELECT Dno, COUNT(*) AS Employee_Count FROM EMPLOYEE GROUP BY Dno;",
            "Projects and locations": "SELECT Pname, Plocation FROM PROJECT;",
            "Total project hours": "SELECT Pnumber, SUM(CAST(Hours AS REAL)) AS Total_Hours FROM WORKS_ON GROUP BY Pnumber;"
        }
        choice = st.selectbox("SQL examples", list(examples.keys()))
        default = examples[choice]
        if "query_editor" not in st.session_state or st.session_state.get("last_example_choice") != choice:
            st.session_state.query_editor = default
            st.session_state.last_example_choice = choice
        query = st.text_area("Enter SQL query", height=180, placeholder="SELECT * FROM EMPLOYEE;", key="query_editor")
        x,y = st.columns([1,1])
        run = x.button("▶ Execute query", type="primary", use_container_width=True)
        clear = y.button("Clear query", use_container_width=True)
        if clear:
            st.session_state.query_editor = ""
            st.rerun()
        if run:
            try:
                result = execute_query(query)
                st.success(f"Query executed successfully · {len(result):,} row(s) returned")
                st.dataframe(result, use_container_width=True, hide_index=True, height=380)
                st.download_button("⬇ Download query result as CSV", result.to_csv(index=False).encode("utf-8-sig"),
                                   file_name="query_result.csv", mime="text/csv")
                log_query(st.session_state.user, query, len(result))
            except Exception as e:
                st.error(f"Query could not be executed: {e}")

    elif page == "Database Structure":
        st.subheader("Tables, columns and keys")
        for t in tables:
            with st.expander(t, expanded=False):
                info = table_info(t)
                schema = pd.DataFrame(info, columns=["Column ID","Column Name","Data Type","Not Null","Default","Primary Key"])
                st.dataframe(schema, use_container_width=True, hide_index=True)
                with get_conn() as con:
                    fks = con.execute(f'PRAGMA foreign_key_list("{t}")').fetchall()
                if fks:
                    st.markdown("**Foreign key relationships**")
                    st.dataframe(pd.DataFrame(fks, columns=["ID","Sequence","Referenced Table","From Column","To Column","On Update","On Delete","Match"]),
                                 use_container_width=True, hide_index=True)

    elif page == "Reports & Analytics":
        st.subheader("Company reports")
        if "EMPLOYEE" in tables:
            emp = read_table("EMPLOYEE")
            if "Salary" in emp.columns:
                emp["Salary"] = pd.to_numeric(emp["Salary"], errors="coerce")
                st.markdown("### Salary overview")
                a,b,c = st.columns(3)
                a.metric("Average salary", f"{emp['Salary'].mean():,.0f}" if emp["Salary"].notna().any() else "—")
                b.metric("Highest salary", f"{emp['Salary'].max():,.0f}" if emp["Salary"].notna().any() else "—")
                c.metric("Lowest salary", f"{emp['Salary'].min():,.0f}" if emp["Salary"].notna().any() else "—")
            if "Dno" in emp.columns:
                salary_dept = emp.groupby("Dno", dropna=False)["Salary"].mean().reset_index(name="Average Salary")
                st.markdown("### Average salary by department number")
                st.dataframe(salary_dept, use_container_width=True, hide_index=True)
                if not salary_dept.empty:
                    fig = px.bar(salary_dept, x="Dno", y="Average Salary", color_discrete_sequence=[PURPLE])
                    st.plotly_chart(fig, use_container_width=True)
        if "WORKS_ON" in tables:
            work = read_table("WORKS_ON")
            if "Hours" in work.columns:
                work["Hours"] = pd.to_numeric(work["Hours"], errors="coerce")
                totals = work.groupby("Pnumber")["Hours"].sum().reset_index(name="Total Hours")
                st.markdown("### Project working hours")
                st.dataframe(totals, use_container_width=True, hide_index=True)
                if not totals.empty:
                    fig2 = px.bar(totals, x="Pnumber", y="Total Hours", color_discrete_sequence=[TEAL])
                    st.plotly_chart(fig2, use_container_width=True)

    elif page == "Query History":
        st.subheader("Your recent query history")
        with get_conn() as con:
            hist = pd.read_sql_query("SELECT Query_Text, Executed_At, Rows_Returned FROM APP_QUERY_HISTORY WHERE User_ID = ? ORDER BY History_ID DESC LIMIT 100",
                                     con, params=(st.session_state.user,))
        if hist.empty:
            st.info("No queries have been recorded for this account yet.")
        else:
            st.dataframe(hist, use_container_width=True, hide_index=True)
            st.download_button("Download query history", hist.to_csv(index=False).encode("utf-8-sig"),
                               file_name="query_history.csv", mime="text/csv")

    elif page == "About Project":
        st.subheader("About Company-1 Database")
        st.write("A Streamlit-based interface for exploring the Company-1 relational database using SQLite.")
        st.markdown("""
        **Core modules**
        - User login and registration
        - Company table browser and CSV export
        - Read-only SQL query editor
        - Database schema and relationship viewer
        - Reports and visual analytics
        - Per-user query history
        """)
        st.caption("Developed by PRIYA · DATA ANALYST CUM DEVELOPER · IPEC SOLUTIONS PVT. LTD., BANGALORE")

def main():
    initialize_app_tables()
    if "authenticated" not in st.session_state:
        st.session_state.authenticated = False
    if not st.session_state.authenticated:
        login_screen()
    else:
        main_app()

if __name__ == "__main__":
    main()
