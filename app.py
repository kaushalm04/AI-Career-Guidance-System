
import os
import re
import json
from pathlib import Path
import secrets
import time
from datetime import timedelta
from threading import Lock
import mysql.connector
import webbrowser
from threading import Timer

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    flash,
    session,
    abort
)

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)

from dotenv import load_dotenv
from db_config import get_db_connection
from career_engine import enrich_recommendations, career_by_title, SKILL_OPTIONS, CAREERS
from werkzeug.utils import secure_filename
from resume_analyzer import extract_resume_text, analyze_resume


# ==========================================
# INITIALIZE FLASK APPLICATION
# ==========================================

load_dotenv()

app = Flask(__name__)

app.secret_key = os.getenv("SECRET_KEY")

if not app.secret_key:
    raise RuntimeError("Add SECRET_KEY to your .env file")


# Phase 3: shared security controls
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.getenv("COOKIE_SECURE", "0") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
    MAX_CONTENT_LENGTH=6 * 1024 * 1024,
)
LOGIN_ATTEMPTS = {}
LOGIN_LOCK = Lock()


def login_limited(key, record=False, clear=False):
    now = time.monotonic()
    with LOGIN_LOCK:
        for old in list(LOGIN_ATTEMPTS):
            if LOGIN_ATTEMPTS[old][1] <= now:
                del LOGIN_ATTEMPTS[old]
        if clear:
            LOGIN_ATTEMPTS.pop(key, None)
            return False
        count, expiry = LOGIN_ATTEMPTS.get(key, (0, now + 900))
        if count >= 5:
            return True
        if record:
            if len(LOGIN_ATTEMPTS) >= 10000 and key not in LOGIN_ATTEMPTS:
                return True
            LOGIN_ATTEMPTS[key] = (count + 1, expiry)
        return False


def form_token():
    if "form_csrf" not in session:
        session["form_csrf"] = secrets.token_hex(32)
    return session["form_csrf"]


@app.context_processor
def security_context():
    return {"form_token": form_token}


@app.before_request
def protect_forms():
    if request.method == "POST":
        expected = session.get("form_csrf", "")
        supplied = request.form.get("form_csrf", "")
        if not expected or not secrets.compare_digest(expected.encode(), supplied.encode()):
            abort(400, "Invalid or expired form. Refresh the page and try again.")


@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Cache-Control"] = "no-store"
    return response


@app.errorhandler(413)
def upload_too_large(error):
    return "Request too large. Resume files must be 5 MB or smaller.", 413


# ==========================================
# HOME PAGE
# ==========================================

@app.route("/")
def home():
    return render_template("index.html")


# ==========================================
# STUDENT REGISTRATION
# ==========================================

@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get(
            "confirm_password", ""
        )

        # Validate registration details
        if not name or not email or not password:
            flash("Please fill in all fields.", "danger")
            return redirect(url_for("register"))

        if len(name) > 100 or len(email) > 254 or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email) or len(password) > 256:
            flash("Invalid registration details or password too long.", "danger")
            return redirect(url_for("register"))

        if not (len(password) >= 8 and re.search(r"[A-Z]", password)
                and re.search(r"[a-z]", password) and re.search(r"[0-9]", password)
                and re.search(r"[^a-zA-Z0-9\s]", password)):
            flash("Password must contain at least 8 characters, one uppercase letter, one lowercase letter, one number and one special character.", "danger")
            return redirect(url_for("register"))

        if password != confirm_password:
            flash("Passwords do not match.", "danger")
            return redirect(url_for("register"))

        connection = None
        cursor = None

        try:
            connection = get_db_connection()
            cursor = connection.cursor()

            hashed_password = generate_password_hash(
                password
            )

            query = """
                INSERT INTO students
                (name, email, password)
                VALUES (%s, %s, %s)
            """

            cursor.execute(
                query,
                (name, email, hashed_password)
            )

            connection.commit()

            flash(
                "Registration successful! Please login.",
                "success"
            )

            return redirect(url_for("login"))

        except mysql.connector.IntegrityError:
            flash(
                "This email is already registered.",
                "warning"
            )

        except mysql.connector.Error:
            app.logger.exception(
                "Student registration database error"
            )
            flash(
                "Database error. Please try again.",
                "danger"
            )

        finally:
            if cursor is not None:
                cursor.close()

            if connection is not None:
                if connection.is_connected():
                    connection.close()

    return render_template("register.html")


# ==========================================
# STUDENT LOGIN
# ==========================================

@app.route("/login", methods=["GET", "POST"])
def login():

    if "student_id" in session:
        return redirect(url_for("dashboard"))

    if request.method == "POST":

        email = request.form.get(
            "email", ""
        ).strip().lower()

        password = request.form.get(
            "password", ""
        )

        if not email or not password:
            flash(
                "Please enter email and password.",
                "danger"
            )
            return redirect(url_for("login"))

        key = request.remote_addr or "unknown"
        if login_limited(key, record=True):
            flash("Too many login attempts. Please try again in 15 minutes.", "warning")
            return redirect(url_for("login"))
        if len(email) > 254 or len(password) > 256:
            flash("Invalid email or password.", "danger")
            return redirect(url_for("login"))

        connection = None
        cursor = None

        try:
            connection = get_db_connection()

            cursor = connection.cursor(
                dictionary=True
            )

            query = """
                SELECT student_id, name, email, password
                FROM students
                WHERE email = %s
            """

            cursor.execute(query, (email,))

            student = cursor.fetchone()

            if student and check_password_hash(
                student["password"],
                password
            ):

                login_limited(key, clear=True)
                session.clear()
                session.permanent = True

                session["student_id"] = student[
                    "student_id"
                ]

                session["student_name"] = student[
                    "name"
                ]

                session["student_email"] = student[
                    "email"
                ]

                flash(
                    "Login successful! Welcome back.",
                    "success"
                )

                return redirect(
                    url_for("dashboard")
                )

            else:
                flash(
                    "Invalid email or password.",
                    "danger"
                )

        except mysql.connector.Error:
            app.logger.exception(
                "Student login database error"
            )

            flash(
                "Database connection error.",
                "danger"
            )

        finally:
            if cursor is not None:
                cursor.close()

            if connection is not None:
                if connection.is_connected():
                    connection.close()

    return render_template("login.html")


# ==========================================
# STUDENT DASHBOARD
# ==========================================

@app.route("/dashboard")
def dashboard():

    if "student_id" not in session:
        flash("Please login first.", "warning")
        return redirect(url_for("login"))

    return render_template(
        "dashboard.html",
        student_name=session.get("student_name"),
        student_email=session.get("student_email")
    )


# ==========================================
# STUDENT PROFILE - VIEW, SAVE AND EDIT
# ==========================================

@app.route("/profile", methods=["GET", "POST"])
def profile():

    # Allow only logged-in students
    if "student_id" not in session:
        flash("Please login first.", "warning")
        return redirect(url_for("login"))

    student_id = session["student_id"]

    connection = None
    cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        # ==================================
        # SAVE OR UPDATE PROFILE
        # ==================================

        if request.method == "POST":

            phone = request.form.get(
                "phone", ""
            ).strip()

            education = request.form.get(
                "education", ""
            ).strip()

            college = request.form.get(
                "college", ""
            ).strip()

            graduation_year = request.form.get(
                "graduation_year", ""
            ).strip()

            # Save multiple selected interests
            selected_interests = request.form.getlist(
                "interests"
            )

            interests = ", ".join(
                selected_interests
            )

            # Save selected career goal
            career_goal = request.form.get(
                "career_goal", ""
            ).strip()

            if not all((phone, education, college, graduation_year, interests.strip(), career_goal)) or not any(i.strip() for i in selected_interests):
                flash("Please complete all profile fields and select at least one interest.", "danger")
                return redirect(url_for("profile"))
            if not re.fullmatch(r"[6-9][0-9]{9}", phone):
                flash("Enter a valid 10-digit Indian mobile number.", "danger")
                return redirect(url_for("profile"))
            if education not in {"BSc Computer Science", "BCA", "BSc IT", "BTech", "MCA", "MSc Computer Science", "Other"}:
                flash("Select a valid education option.", "danger")
                return redirect(url_for("profile"))
            if career_goal not in {c['title'] for c in CAREERS}:
                flash("Select a valid career goal.", "danger")
                return redirect(url_for("profile"))

            # ==================================
            # VALIDATE FIELD LENGTHS
            # ==================================

            if (
                len(phone) > 15 or
                len(education) > 100 or
                len(college) > 150 or
                len(interests) > 5000 or
                len(career_goal) > 150
            ):
                flash(
                    "One or more fields are too long.",
                    "danger"
                )
                return redirect(url_for("profile"))

            # ==================================
            # VALIDATE GRADUATION YEAR
            # ==================================

            if graduation_year:

                if (
                    not re.fullmatch(r"[0-9]{4}", graduation_year) or
                    not 2020 <= int(graduation_year) <= 2040
                ):
                    flash(
                        "Enter a valid graduation year.",
                        "danger"
                    )
                    return redirect(url_for("profile"))

                graduation_year = int(
                    graduation_year
                )

            else:
                graduation_year = None

            # ==================================
            # INSERT OR UPDATE STUDENT PROFILE
            # ==================================

            query = """
                INSERT INTO student_profiles
                (
                    student_id,
                    phone,
                    education,
                    college,
                    graduation_year,
                    interests,
                    career_goal
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s)

                ON DUPLICATE KEY UPDATE
                    phone = %s,
                    education = %s,
                    college = %s,
                    graduation_year = %s,
                    interests = %s,
                    career_goal = %s
            """

            values = (
                student_id,
                phone,
                education,
                college,
                graduation_year,
                interests,
                career_goal,
                phone,
                education,
                college,
                graduation_year,
                interests,
                career_goal
            )

            cursor.execute(query, values)

            # Save data to MySQL
            connection.commit()

            flash(
                "Profile saved successfully! "
                "Welcome to Career Guidance.",
                "success"
            )

            # Automatically open Career Guidance
            return redirect(
                url_for("career_guidance")
            )

        # ==================================
        # LOAD STUDENT PROFILE DETAILS
        # ==================================

        cursor.execute(
            """
            SELECT
                s.name,
                s.email,
                p.phone,
                p.education,
                p.college,
                p.graduation_year,
                p.interests,
                p.career_goal
            FROM students AS s
            LEFT JOIN student_profiles AS p
                ON s.student_id = p.student_id
            WHERE s.student_id = %s
            """,
            (student_id,)
        )

        student = cursor.fetchone()

        if student is None:
            session.clear()
            flash(
                "Student account not found.",
                "danger"
            )
            return redirect(url_for("login"))

        return render_template(
            "profile.html",
            student=student
        )

    except mysql.connector.Error:

        app.logger.exception(
            "Student profile database error"
        )

        if connection is not None:
            connection.rollback()

        flash(
            "Unable to load or save profile.",
            "danger"
        )

        return redirect(url_for("dashboard"))

    finally:

        if cursor is not None:
            cursor.close()

        if connection is not None:
            if connection.is_connected():
                connection.close()


# ==========================================
# ADVANCED CAREER GUIDANCE
# ==========================================

@app.route('/career-guidance', methods=['GET', 'POST'])
def career_guidance():
    if 'student_id' not in session:
        flash('Please login first.', 'warning')
        return redirect(url_for('login'))

    # CSRF protection for skill and roadmap form submissions.
    if 'career_csrf' not in session:
        session['career_csrf'] = secrets.token_hex(24)

    student_id = session['student_id']
    connection = None
    cursor = None
    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        if request.method == 'POST':
            if not secrets.compare_digest(
                request.form.get('csrf_token', '').encode(), session['career_csrf'].encode()
            ):
                abort(400, 'Invalid form token. Refresh the page and try again.')

            action = request.form.get('action', '')
            if action == 'save_skills':
                selected = set(request.form.getlist('skills'))
                if len(selected) > len(SKILL_OPTIONS) or not selected.issubset(set(SKILL_OPTIONS)):
                    abort(400, 'Invalid skill selection')
                cursor.execute('DELETE FROM career_student_skills WHERE student_id = %s', (student_id,))
                if selected:
                    cursor.executemany(
                        'INSERT INTO career_student_skills (student_id, skill_name) VALUES (%s, %s)',
                        [(student_id, skill) for skill in sorted(selected)]
                    )
                connection.commit()
                flash('Your selected skills have been saved.', 'success')
            elif action == 'toggle_step':
                title = request.form.get('career_title', '')
                step_text = request.form.get('step_text', '')
                career = career_by_title(title)
                if not career or step_text not in career['roadmap']:
                    abort(400, 'Invalid roadmap step')
                complete = request.form.get('completed') == '1'
                cursor.execute(
                    '''INSERT INTO career_roadmap_progress
                       (student_id, career_title, step_text, completed)
                       VALUES (%s, %s, %s, %s)
                       ON DUPLICATE KEY UPDATE completed = %s''',
                    (student_id, title, step_text, int(complete), int(complete))
                )
                connection.commit()
                flash('Roadmap progress updated.', 'success')
            else:
                abort(400, 'Unknown action')
            return redirect(url_for('career_guidance', category=request.form.get('category', '')))

        cursor.execute(
            '''SELECT s.name, s.email, p.education, p.interests, p.career_goal
               FROM students s LEFT JOIN student_profiles p
               ON s.student_id = p.student_id WHERE s.student_id = %s''',
            (student_id,)
        )
        student = cursor.fetchone()
        if student is None:
            session.clear()
            flash('Student account not found.', 'danger')
            return redirect(url_for('login'))

        cursor.execute('SELECT skill_name FROM career_student_skills WHERE student_id = %s', (student_id,))
        known_skills = [r['skill_name'] for r in cursor.fetchall()]
        cursor.execute(
            'SELECT career_title, step_text FROM career_roadmap_progress WHERE student_id = %s AND completed = 1',
            (student_id,)
        )
        completed_steps = {(r['career_title'], r['step_text']) for r in cursor.fetchall()}
        recommendations = enrich_recommendations(student, known_skills)
        for career in recommendations:
            career['steps_done'] = sum((career['title'], step) in completed_steps for step in career['roadmap'])
            career['progress_pct'] = round(100 * career['steps_done'] / len(career['roadmap']))

        # Career comparison is restricted to the known career catalog.
        titles = {c['title'] for c in recommendations}
        first = request.args.get('first', recommendations[0]['title'])
        second = request.args.get('second', recommendations[1]['title'])
        if first not in titles:
            first = recommendations[0]['title']
        if second not in titles:
            second = recommendations[1]['title']
        comparison = [next(c for c in recommendations if c['title'] == t) for t in (first, second)]

        selected_category = request.args.get('category', '')
        categories = {c['category'] for c in recommendations}
        if selected_category not in categories | {'all', ''}:
            selected_category = ''
        visible_careers = (recommendations if selected_category == 'all' else
                           [c for c in recommendations if c['category'] == selected_category]
                           if selected_category else recommendations[:6])
        return render_template(
            'career_guidance.html', student=student, recommendations=recommendations,
            known_skills=known_skills, skill_options=SKILL_OPTIONS,
            completed_steps=completed_steps, comparison=comparison,
            csrf_token=session['career_csrf'], visible_careers=visible_careers, selected_category=selected_category
        )
    except mysql.connector.Error:
        app.logger.exception('Advanced career guidance database error')
        if connection is not None:
            connection.rollback()
        flash('Unable to load career guidance. Please try again.', 'danger')
        return redirect(url_for('dashboard'))
    finally:
        if cursor is not None:
            cursor.close()
        if connection is not None and connection.is_connected():
            connection.close()


@app.route('/resume-analyzer', methods=['GET', 'POST'])
def resume_analyzer():
    if 'student_id' not in session:
        flash('Please login first.', 'warning')
        return redirect(url_for('login'))

    if 'resume_csrf' not in session:
        session['resume_csrf'] = secrets.token_hex(24)

    student_id = session['student_id']
    selected_title = request.form.get('career_title', '') if request.method == 'POST' else ''
    result = None
    connection = None
    cursor = None
    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)
        if request.method == 'POST':
            if not secrets.compare_digest(request.form.get('csrf_token', '').encode(), session['resume_csrf'].encode()):
                abort(400, 'Invalid form token. Refresh the page and try again.')
            career = next((c for c in CAREERS if c['title'] == selected_title), None)
            if career is None:
                flash('Select a valid career.', 'danger')
                return redirect(url_for('resume_analyzer'))
            upload = request.files.get('resume')
            if not upload or not upload.filename:
                flash('Please select a PDF or DOCX resume.', 'danger')
                return redirect(url_for('resume_analyzer'))
            filename = secure_filename(upload.filename)
            extension = Path(filename).suffix.lower()
            if extension not in {'.pdf', '.docx'}:
                flash('Only PDF and DOCX files are supported.', 'danger')
                return redirect(url_for('resume_analyzer'))
            # Limit read size even when request content length is not supplied.
            data = upload.stream.read(5 * 1024 * 1024 + 1)
            if len(data) > 5 * 1024 * 1024:
                flash('File must be 5 MB or smaller.', 'danger')
                return redirect(url_for('resume_analyzer'))
            try:
                text = extract_resume_text(data, extension)
            except ValueError as exc:
                flash(str(exc), 'danger')
                return redirect(url_for('resume_analyzer'))
            job_description = request.form.get('job_description', '').strip()
            if len(job_description) > 12000:
                flash('Job description must be 12,000 characters or fewer.', 'danger')
                return redirect(url_for('resume_analyzer'))
            result = analyze_resume(text, career, job_description)
            cursor.execute(
                '''INSERT INTO resume_analyses
                   (student_id, original_filename, career_title, match_score,
                    skill_coverage, result_json)
                   VALUES (%s, %s, %s, %s, %s, %s)''',
                (student_id, filename[:255], selected_title, result['score'],
                 result['skill_coverage'], json.dumps(result))
            )
            connection.commit()
            flash('Resume analysis completed and saved to history.', 'success')

        cursor.execute(
            '''SELECT analysis_id, original_filename, career_title, match_score,
                      skill_coverage, created_at
               FROM resume_analyses WHERE student_id = %s
               ORDER BY analysis_id DESC LIMIT 10''',
            (student_id,)
        )
        history = cursor.fetchall()
        return render_template(
            'resume_analyzer.html', careers=CAREERS, selected_title=selected_title,
            result=result, history=history, csrf_token=session['resume_csrf']
        )
    except mysql.connector.Error:
        app.logger.exception('Resume analyzer database error')
        if connection is not None:
            connection.rollback()
        flash('Unable to save or load resume analysis. Please try again.', 'danger')
        return redirect(url_for('dashboard'))
    finally:
        if cursor is not None:
            cursor.close()
        if connection is not None and connection.is_connected():
            connection.close()


# ==========================================
# STUDENT LOGOUT
# ==========================================

@app.route("/logout", methods=["POST"])
def logout():

    session.clear()

    flash(
        "You have logged out successfully.",
        "success"
    )

    return redirect(url_for("login"))


# ==========================================
# AUTOMATICALLY OPEN CHROME
# ==========================================

def open_browser():
    url = "http://127.0.0.1:5000/"

    chrome_path = r"C:\Program Files\Google\Chrome\Application\chrome.exe"

    if os.path.exists(chrome_path):
        webbrowser.register(
            "chrome",
            None,
            webbrowser.BackgroundBrowser(chrome_path)
        )
        webbrowser.get("chrome").open(url)
    else:
        webbrowser.open(url)


# ==========================================
# RUN FLASK APPLICATION
# ==========================================

if __name__ == "__main__":

    if os.getenv("OPEN_BROWSER", "1") == "1":
        Timer(1.5, open_browser).start()

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
