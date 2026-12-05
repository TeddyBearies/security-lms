"""SkillSphere, restored from the original Flask application."""

import functools
import json
import os
import secrets
from datetime import date
from urllib.parse import urlsplit

import click
from flask import Flask, abort, g, redirect, render_template, request, session, url_for
import mysql.connector
from mysql.connector import Error
from werkzeug.security import check_password_hash, generate_password_hash

from demo import populate_demo

app = Flask(__name__)
app.config["LMS_NAME"] = "CampusShield"
app.secret_key = os.environ.get("SKILLSPHERE_SESSION_SECRET") or secrets.token_bytes(32)
app.config["SESSION_COOKIE_NAME"] = "skillsphere_session"
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"


@app.context_processor
def site_layout():
    return {
        "site_name": app.config["LMS_NAME"],
        "home_url": url_for("index"),
        "current_year": date.today().year,
        "base_css": url_for("static", filename="css/base.css"),
        "site_css": url_for("static", filename="css/layouts/site.css"),
        "site_nav_template": "partials/flask_nav.html",
        "site_messages_template": "partials/flask_messages.html",
    }


def get_db():
    if "db" not in g:
        options = {
            "database": os.environ.get("SKILLSPHERE_DB", "skillsphere"),
            "user": os.environ.get("SKILLSPHERE_DB_USER", "skillsphere"),
            "password": os.environ.get("SKILLSPHERE_DB_PASSWORD", ""),
        }
        socket = os.environ.get("SKILLSPHERE_DB_SOCKET")
        if socket:
            options["unix_socket"] = socket
        else:
            options["host"] = os.environ.get("SKILLSPHERE_DB_HOST", "127.0.0.1")
            options["port"] = int(os.environ.get("SKILLSPHERE_DB_PORT", 3306))
        g.db = mysql.connector.connect(**options)
    return g.db


@app.teardown_appcontext
def close_db(error=None):
    connection = g.pop("db", None)
    if connection is not None:
        connection.close()


def after_login(endpoint):
    # SkillSphere puts the requested page in next when a visitor needs to sign in.
    target = urlsplit(request.args.get("next", ""))
    if (
        target.path.startswith("/")
        and not target.path.startswith("//")
        and (not target.netloc or target.netloc == request.host)
        and target.scheme in ("", "http", "https")
        and chr(92) not in target.path
    ):
        return target.path + ("?" + target.query if target.query else "")
    return url_for(endpoint)


# --- Decorators
def login_required(view):
    @functools.wraps(view)
    def wrapped_view(**kwargs):
        if "user_id" not in session:
            return redirect(url_for("select_login", next=request.url))
        return view(**kwargs)

    return wrapped_view


def admin_required(view):
    @functools.wraps(view)
    def wrapped_view(**kwargs):
        if "user_id" not in session:
            return redirect(url_for("login_admin", next=request.url))
        if session.get("role") != "admin":
            abort(403)
        return view(**kwargs)

    return wrapped_view


def student_required(view):
    @functools.wraps(view)
    def wrapped_view(**kwargs):
        if "user_id" not in session:
            return redirect(url_for("login_student", next=request.url))
        if session.get("role") != "student":
            abort(403)
        return view(**kwargs)

    return wrapped_view


def instructor_required(view):
    @functools.wraps(view)
    def wrapped_view(**kwargs):
        if "user_id" not in session:
            return redirect(url_for("login_instructor", next=request.url))
        if session.get("role") != "instructor":
            abort(403)
        return view(**kwargs)

    return wrapped_view


# --- General Routes
@app.route("/")
def index():
    return render_template(
        "public/home.html", show_features=True,
        home_css=url_for("static", filename="css/public/home.css"),
        home_actions_template="partials/flask_home_actions.html",
    )


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))


@app.route("/login")
def select_login():
    return redirect(url_for("login_student"))


# --- Login Routes
@app.route("/login/student", methods=["GET", "POST"])
def login_student():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        email = request.form.get("email")
        password = request.form.get("password")
        db = get_db()
        error = False
        cursor = None
        if not email or not password:
            error = True
        if not error and db:
            try:
                cursor = db.cursor(dictionary=True)
                cursor.execute(
                    "SELECT StudentID, Email, Password, FName FROM Student WHERE Email = %s",
                    (email,),
                )
                user = cursor.fetchone()
                if user and check_password_hash(user["Password"], password):
                    session.clear()
                    session["user_id"] = user["StudentID"]
                    session["role"] = "student"
                    session["user_fname"] = user["FName"]
                    return redirect(after_login("dashboard"))
                else:
                    error = True
            except Error as e:
                error = True
            finally:
                if cursor:
                    cursor.close()
        elif not db:
            error = True
        if error:
            pass
    return render_template("auth/student.html")


@app.route("/login/instructor", methods=["GET", "POST"])
def login_instructor():
    if "user_id" in session:
        return redirect(url_for("instructor_dashboard"))
    if request.method == "POST":
        email = request.form.get("email")
        password = request.form.get("password")
        db = get_db()
        error = False
        cursor = None
        if not email or not password:
            error = True
        if not error and db:
            try:
                cursor = db.cursor(dictionary=True)
                cursor.execute(
                    "SELECT InstructorID, Email, Password, FName FROM Instructor WHERE Email = %s",
                    (email,),
                )
                user = cursor.fetchone()
                if user and check_password_hash(user["Password"], password):
                    session.clear()
                    session["user_id"] = user["InstructorID"]
                    session["role"] = "instructor"
                    session["user_fname"] = user["FName"]
                    return redirect(after_login("instructor_dashboard"))
                else:
                    error = True
            except Error as e:
                error = True
            finally:
                if cursor:
                    cursor.close()
        elif not db:
            error = True
        if error:
            pass
    return render_template("auth/instructor.html")


@app.route("/login/admin", methods=["GET", "POST"])
def login_admin():
    if "user_id" in session:
        return redirect(url_for("admin_dashboard"))
    if request.method == "POST":
        email = request.form.get("email")
        password = request.form.get("password")
        db = get_db()
        error = False
        cursor = None
        if not email or not password:
            error = True
        if not error and db:
            try:
                cursor = db.cursor(dictionary=True)
                cursor.execute(
                    "SELECT AdminID, Email, Password AS Password, FName FROM Admin WHERE Email = %s",
                    (email,),
                )
                user = cursor.fetchone()
                if user and check_password_hash(user["Password"], password):
                    session.clear()
                    session["user_id"] = user["AdminID"]
                    session["role"] = "admin"
                    session["user_fname"] = user["FName"]
                    return redirect(after_login("admin_dashboard"))
                else:
                    error = True
            except Error as e:
                error = True
            finally:
                if cursor:
                    cursor.close()
        elif not db:
            error = True
        if error:
            pass
    return render_template("auth/admin.html")


# --- Registration Route
@app.route("/register", methods=["GET", "POST"])
def register():
    if "user_id" in session:  # redirect
        if session.get("role") == "admin":
            return redirect(url_for("admin_dashboard"))
        elif session.get("role") == "instructor":
            return redirect(url_for("instructor_dashboard"))
        else:
            return redirect(url_for("dashboard"))
    if request.method == "POST":  # get form data
        fname = request.form.get("FName")
        lname = request.form.get("LName")
        email = request.form.get("email")
        password = request.form.get("password")
        error = False
        db = get_db()
        cursor = None
        if not fname or not lname or not email or not password:
            error = True
        if not error and db:
            try:
                cursor = db.cursor(dictionary=True)
                cursor.execute(
                    "SELECT StudentID FROM Student WHERE Email = %s", (email,)
                )
                if cursor.fetchone():
                    error = True
                else:
                    sql_insert = "INSERT INTO Student (FName, LName, Email, Password, JoinDate) VALUES (%s, %s, %s, %s, NOW())"
                    cursor.execute(
                        sql_insert,
                        (fname, lname, email, generate_password_hash(password)),
                    )
                    db.commit()
                    return redirect(url_for("login_student"))
            except Error as e:
                db.rollback()
                error = True
            finally:
                if cursor:
                    cursor.close()
        elif not db:
            error = True
        if error:
            pass
    return render_template(
        "auth/register.html", account_title="Create Student Account",
        fields_template="partials/flask_account_fields.html", button_label="Register",
        account_fields=[
            ("FName", "First Name", "text", request.form.get("FName", ""), True),
            ("LName", "Last Name", "text", request.form.get("LName", ""), True),
            ("email", "Email Address", "email", request.form.get("email", ""), True),
            ("password", "Password", "password", "", True),
        ],
        login_url=url_for("login_student"),
    )


# --- Student Routes
@app.route("/dashboard")
@student_required
def dashboard():
    db = get_db()
    courses = []
    cursor = None
    if db:
        try:
            cursor = db.cursor(dictionary=True)
            student_id = session["user_id"]
            sql_courses = "SELECT C.CourseID, C.Title FROM Course C JOIN Enrollment E ON C.CourseID = E.CourseID WHERE E.StudentID = %s ORDER BY C.Title"
            cursor.execute(sql_courses, (student_id,))
            courses = cursor.fetchall()
        except Error as e:
            pass
        finally:
            if cursor:
                cursor.close()
    else:
        pass
    for course in courses:
        course["url"] = url_for("course", course_id=course["CourseID"])
    return render_template(
        "student/dashboard.html",
        courses=courses,
        student_name=session.get("user_fname", "Student"),
        dashboard_css=url_for("static", filename="css/student/dashboard.css"),
        empty_courses="You are not currently enrolled in any courses. Please contact an administrator if you believe this is incorrect.",
    )


@app.route("/course/<int:course_id>")
@student_required
def course(course_id):
    db = get_db()
    course_data = None
    modules = []
    cursor = None
    if db:
        try:
            cursor = db.cursor(dictionary=True)
            student_id = session["user_id"]
            cursor.execute(
                "SELECT EnrollmentID FROM Enrollment WHERE StudentID = %s AND CourseID = %s",
                (student_id, course_id),
            )
            if not cursor.fetchone():
                return redirect(url_for("dashboard"))
            cursor.execute(
                "SELECT CourseID, Title, Description FROM Course WHERE CourseID = %s",
                (course_id,),
            )
            course_data = cursor.fetchone()
            if not course_data:
                abort(404)
            cursor.execute(
                "SELECT ModuleID, Title, Description FROM Module WHERE CourseID = %s ORDER BY ModuleID",
                (course_id,),
            )
            modules = cursor.fetchall()
            modules_by_id = {module["ModuleID"]: module for module in modules}
            for module in modules:
                module["lessons"] = []
            if modules:
                module_ids = [m["ModuleID"] for m in modules]
                format_strings = ",".join(["%s"] * len(module_ids))
                sql_content = f"SELECT ModuleID, Title, ContentType, FilePath FROM Content WHERE ModuleID IN ({format_strings}) ORDER BY ModuleID, Title"
                cursor.execute(sql_content, tuple(module_ids))
                all_content = cursor.fetchall()
                for item in all_content:
                    kind = item["ContentType"].lower()
                    if kind in ("text", "reading"):
                        item["body"] = item["FilePath"]
                    else:
                        item["url"] = item["FilePath"]
                        item["link_label"] = "Link"
                        if kind in ("link", "url", "video", "external tool"):
                            item["link_label"] = "View/Open"
                        elif kind in ("pdf", "file", "document"):
                            item["link_label"] = "Download/View"
                    modules_by_id[item["ModuleID"]]["lessons"].append(item)
        except Error as e:
            return redirect(url_for("dashboard"))
        finally:
            if cursor:
                cursor.close()
    else:
        return redirect(url_for("login_student"))
    return render_template(
        "student/course.html",
        course=course_data,
        modules=modules,
        show_modules=True,
        course_css=url_for("static", filename="css/student/course.css"),
        dashboard_url=url_for("dashboard"),
    )


# --- Instructor Routes
@app.route("/instructor/dashboard")
@instructor_required
def instructor_dashboard():
    db = get_db()
    courses = []
    cursor = None
    if db:
        try:
            cursor = db.cursor(dictionary=True)
            instructor_id = session["user_id"]
            sql = "SELECT CourseID, Title, StartDate, EndDate FROM Course WHERE InstructorID = %s ORDER BY Title"
            cursor.execute(sql, (instructor_id,))
            courses = cursor.fetchall()
        except Error as e:
            pass
        finally:
            if cursor:
                cursor.close()
    else:
        pass
    for course in courses:
        start = course["StartDate"] or "N/A"
        end = course["EndDate"] or "N/A"
        course["Title"] = f"{course['Title']} (ID: {course['CourseID']})"
        course["details"] = f"Dates: {start} - {end}"
        course["url"] = url_for("instructor_manage_modules", course_id=course["CourseID"])
    return render_template(
        "instructor/dashboard.html", courses=courses, page_heading="Instructor Dashboard",
        greeting=f"Welcome, Instructor {session.get('user_fname', '')}!",
        section_heading="Your Assigned Courses:", course_action="View/Manage Modules & Content",
        dashboard_css=url_for("static", filename="css/instructor/dashboard.css"),
    )


@app.route("/instructor/course/<int:course_id>/modules")
@instructor_required
def instructor_manage_modules(course_id):
    db = get_db()
    cursor = None
    modules = []
    course_info = None
    error = False
    instructor_id = session["user_id"]
    if db:
        try:
            cursor = db.cursor(dictionary=True)
            cursor.execute(
                "SELECT CourseID, Title FROM Course WHERE CourseID = %s AND InstructorID = %s",
                (course_id, instructor_id),
            )
            course_info = cursor.fetchone()
            if not course_info:
                return redirect(url_for("instructor_dashboard"))
            cursor.execute(
                "SELECT ModuleID, Title FROM Module WHERE CourseID = %s ORDER BY ModuleID",
                (course_id,),
            )
            modules = cursor.fetchall()
        except Error as e:
            error = True
        finally:
            if cursor:
                cursor.close()
    else:
        error = True
    if error:
        pass
    return render_template(
        "instructor/modules.html", modules=modules, course_info=course_info
    )


@app.route("/instructor/module/<int:module_id>/content", methods=["GET", "POST"])
@instructor_required
def instructor_manage_content(module_id):
    db = get_db()
    cursor = None
    content_items = []
    module_info = None
    error = False
    instructor_id = session["user_id"]
    if db:
        try:
            cursor = db.cursor(dictionary=True)
            sql_verify = "SELECT M.ModuleID, M.Title as ModuleTitle, M.CourseID, C.Title as CourseTitle FROM Module M JOIN Course C ON M.CourseID = C.CourseID WHERE M.ModuleID = %s AND C.InstructorID = %s"
            cursor.execute(sql_verify, (module_id, instructor_id))
            module_info = cursor.fetchone()
            if not module_info:
                return redirect(url_for("instructor_dashboard"))
        except Error as e:
            error = True
        finally:
            if cursor:
                cursor.close()
    else:
        error = True
    if error:
        return redirect(url_for("instructor_dashboard"))
    if request.method == "POST":
        title = request.form.get("title")
        content_type = request.form.get("content_type")
        file_path = request.form.get("file_path")
        if not title or not content_type or not file_path:
            error = True
        if not error and db:
            try:
                cursor = db.cursor()
                sql_insert = "INSERT INTO Content (ModuleID, Title, ContentType, FilePath) VALUES (%s, %s, %s, %s)"
                cursor.execute(sql_insert, (module_id, title, content_type, file_path))
                db.commit()
                return redirect(
                    url_for("instructor_manage_content", module_id=module_id)
                )
            except Error as e:
                db.rollback()
                error = True
            finally:
                if cursor:
                    cursor.close()
        elif not db:
            error = True
        if error:
            pass
    content_items = []
    if db:
        try:
            cursor = db.cursor(dictionary=True)
            cursor.execute(
                "SELECT Title, ContentType, FilePath FROM Content WHERE ModuleID = %s ORDER BY Title",
                (module_id,),
            )
            content_items = cursor.fetchall()
        except Error as e:
            pass
        finally:
            if cursor:
                cursor.close()
    else:
        pass
    return render_template(
        "instructor/content.html", content_items=content_items, module_info=module_info
    )


# --- Instructor Management Routes
@app.route("/instructor/course/<int:course_id>/roster")
@instructor_required
def instructor_manage_roster(course_id):
    db = get_db()
    cursor = None
    course_info = None
    enrollments = []
    available_students = []
    error = False
    instructor_id = session["user_id"]
    if db:
        try:
            cursor = db.cursor(dictionary=True)
            cursor.execute(
                "SELECT CourseID, Title FROM Course WHERE CourseID = %s AND InstructorID = %s",
                (course_id, instructor_id),
            )
            course_info = cursor.fetchone()
            if not course_info:
                return redirect(url_for("instructor_dashboard"))
            sql_enroll = "SELECT S.StudentID, S.FName, S.LName, S.Email, E.EnrollmentDate FROM Student S JOIN Enrollment E ON S.StudentID = E.StudentID WHERE E.CourseID = %s ORDER BY S.LName, S.FName"
            cursor.execute(sql_enroll, (course_id,))
            enrollments = cursor.fetchall()
            enrolled_ids = {e["StudentID"] for e in enrollments}
            sql_all_students = (
                "SELECT StudentID, FName, LName FROM Student ORDER BY LName, FName"
            )
            cursor.execute(sql_all_students)
            all_students = cursor.fetchall()
            available_students = [
                s for s in all_students if s["StudentID"] not in enrolled_ids
            ]
        except Error as e:
            error = True
        finally:
            if cursor:
                cursor.close()
    else:
        error = True
    if error:
        pass
    for student in enrollments:
        student["identifier"] = student["Email"]
        student["unenroll_url"] = url_for(
            "instructor_unenroll_student", course_id=course_id, student_id=student["StudentID"]
        )
    return render_template(
        "instructor/roster.html",
        course_info=course_info,
        enrollments=enrollments,
        available_students=available_students,
        enroll_url=url_for("instructor_enroll_student", course_id=course_id),
        back_url=url_for("instructor_dashboard"), back_label="Back to Dashboard",
        roster_css=url_for("static", filename="css/instructor/modules.css"),
    )


@app.route("/instructor/course/<int:course_id>/enroll", methods=["POST"])
@instructor_required
def instructor_enroll_student(course_id):
    db = get_db()
    cursor = None
    error = False
    instructor_id = session["user_id"]
    student_id = request.form.get("student_id")
    if not student_id:
        error = True
    if not error and db:
        try:
            cursor = db.cursor(dictionary=True)
            cursor.execute(
                "SELECT CourseID FROM Course WHERE CourseID = %s AND InstructorID = %s",
                (course_id, instructor_id),
            )
            if not cursor.fetchone():
                error = True
            else:
                sql_insert = "INSERT INTO Enrollment (StudentID, CourseID, EnrollmentDate) VALUES (%s, %s, NOW())"
                cursor.execute(sql_insert, (student_id, course_id))
                db.commit()
        except Error as e:
            db.rollback()
            error = True
        finally:
            if cursor:
                cursor.close()
    elif not db:
        error = True
    if error:
        pass
    return redirect(url_for("instructor_manage_roster", course_id=course_id))


@app.route(
    "/instructor/course/<int:course_id>/unenroll/<int:student_id>", methods=["POST"]
)
@instructor_required
def instructor_unenroll_student(course_id, student_id):
    db = get_db()
    cursor = None
    error = False
    instructor_id = session["user_id"]
    if db:
        try:
            cursor = db.cursor(dictionary=True)
            cursor.execute(
                "SELECT CourseID FROM Course WHERE CourseID = %s AND InstructorID = %s",
                (course_id, instructor_id),
            )
            if not cursor.fetchone():
                error = True
            else:
                sql_delete = (
                    "DELETE FROM Enrollment WHERE StudentID = %s AND CourseID = %s"
                )
                cursor.execute(sql_delete, (student_id, course_id))
                db.commit()
        except Error as e:
            db.rollback()
            error = True
        finally:
            if cursor:
                cursor.close()
    else:
        error = True
    if error:
        pass
    return redirect(url_for("instructor_manage_roster", course_id=course_id))


# --- Admin Routes
@app.route("/admin/dashboard")
@admin_required
def admin_dashboard():
    return render_template("admin/dashboard.html")


@app.route("/admin/courses", methods=["GET", "POST"])
@admin_required
def admin_manage_courses():
    db = get_db()
    cursor = None
    instructors = []
    courses = []
    if request.method == "POST":
        title = request.form.get("title")
        description = request.form.get("description")
        instructor_id = request.form.get("instructor_id") or None
        start_date = request.form.get("start_date") or None
        end_date = request.form.get("end_date") or None
        error = False
        if not title:
            error = True
        if instructor_id == "":
            instructor_id = None
        if start_date == "":
            start_date = None
        if end_date == "":
            end_date = None
        if not error and db:
            try:
                cursor = db.cursor()
                sql_insert = "INSERT INTO Course (Title, Description, InstructorID, StartDate, EndDate) VALUES (%s, %s, %s, %s, %s)"
                cursor.execute(
                    sql_insert,
                    (title, description, instructor_id, start_date, end_date),
                )
                db.commit()
                return redirect(url_for("admin_manage_courses"))
            except Error as e:
                db.rollback()
                error = True
            finally:
                if cursor:
                    cursor.close()
        elif not db:
            error = True
        if error:
            pass
    if db:
        try:
            cursor = db.cursor(dictionary=True)
            cursor.execute(
                "SELECT InstructorID, FName, LName FROM Instructor ORDER BY LName, FName"
            )
            instructors = cursor.fetchall()
            sql_list = "SELECT C.*, I.FName as InstructorFName, I.LName as InstructorLName FROM Course C LEFT JOIN Instructor I ON C.InstructorID = I.InstructorID ORDER BY C.Title"
            cursor.execute(sql_list)
            courses = cursor.fetchall()
        except Error as e:
            pass
        finally:
            if cursor:
                cursor.close()
    else:
        pass
    return render_template(
        "admin/manage_courses.html", courses=courses, instructors=instructors
    )


@app.route("/admin/courses/delete/<int:course_id>", methods=["POST"])
@admin_required
def admin_delete_course(course_id):
    db = get_db()
    cursor = None
    error = False
    if not db:
        error = True
    else:
        try:
            cursor = db.cursor(dictionary=True)
            cursor.execute(
                "SELECT ModuleID FROM Module WHERE CourseID = %s", (course_id,)
            )
            modules_to_delete = cursor.fetchall()
            module_ids = [m["ModuleID"] for m in modules_to_delete]
            if module_ids:
                format_strings = ",".join(["%s"] * len(module_ids))
                sql_delete_content = (
                    f"DELETE FROM Content WHERE ModuleID IN ({format_strings})"
                )
                cursor.execute(sql_delete_content, tuple(module_ids))
            cursor.execute("DELETE FROM Module WHERE CourseID = %s", (course_id,))
            cursor.execute("DELETE FROM Enrollment WHERE CourseID = %s", (course_id,))
            cursor.execute("DELETE FROM Course WHERE CourseID = %s", (course_id,))
            db.commit()
        except Error as e:
            db.rollback()
            error = True
        finally:
            if cursor:
                cursor.close()
    if error:
        pass
    return redirect(url_for("admin_manage_courses"))


@app.route("/admin/courses/<int:course_id>/modules", methods=["GET", "POST"])
@admin_required
def admin_manage_modules(course_id):
    db = get_db()
    cursor = None
    modules = []
    course_title = "Unknown"
    error = False
    if db:
        try:
            cursor = db.cursor(dictionary=True)
            cursor.execute("SELECT Title FROM Course WHERE CourseID = %s", (course_id,))
            course_info = cursor.fetchone()
            if course_info:
                course_title = course_info["Title"]
            else:
                return redirect(url_for("admin_manage_courses"))
        except Error as e:
            error = True
            return redirect(url_for("admin_manage_courses"))
        finally:
            if cursor:
                cursor.close()
    if request.method == "POST":
        title = request.form.get("title")
        description = request.form.get("description") or None
        if not title:
            error = True
        if not error and db:
            try:
                cursor = db.cursor()
                sql_insert = "INSERT INTO Module (CourseID, Title, Description) VALUES (%s, %s, %s)"
                cursor.execute(sql_insert, (course_id, title, description))
                db.commit()
                return redirect(url_for("admin_manage_modules", course_id=course_id))
            except Error as e:
                db.rollback()
                error = True
            finally:
                if cursor:
                    cursor.close()
        elif not db:
            error = True
        if error:
            pass
    if db and not error:
        try:
            cursor = db.cursor(dictionary=True)
            cursor.execute(
                "SELECT ModuleID, Title FROM Module WHERE CourseID = %s ORDER BY ModuleID",
                (course_id,),
            )
            modules = cursor.fetchall()
        except Error as e:
            error = True
        finally:
            if cursor:
                cursor.close()
    elif not db:
        error = True
    if error:
        pass
    return render_template(
        "admin/manage_modules.html",
        modules=modules,
        course_id=course_id,
        course_title=course_title,
    )


@app.route("/admin/modules/delete/<int:module_id>", methods=["POST"])
@admin_required
def admin_delete_module(module_id):
    db = get_db()
    cursor = None
    error = False
    course_id = None
    if not db:
        error = True
    else:
        try:
            cursor = db.cursor(dictionary=True)
            cursor.execute(
                "SELECT CourseID FROM Module WHERE ModuleID = %s", (module_id,)
            )
            module_info = cursor.fetchone()
            if module_info:
                course_id = module_info["CourseID"]
            else:
                error = True
            if not error:
                cursor.execute("DELETE FROM Content WHERE ModuleID = %s", (module_id,))
                cursor.execute("DELETE FROM Module WHERE ModuleID = %s", (module_id,))
                db.commit()
        except Error as e:
            db.rollback()
            error = True
        finally:
            if cursor:
                cursor.close()
    if error:
        pass
    if course_id:
        return redirect(url_for("admin_manage_modules", course_id=course_id))
    else:
        return redirect(url_for("admin_manage_courses"))


@app.route("/admin/modules/<int:module_id>/content", methods=["GET", "POST"])
@admin_required
def admin_manage_content(module_id):
    db = get_db()
    cursor = None
    content_items = []
    module_info = {}
    error = False
    if db:
        try:
            cursor = db.cursor(dictionary=True)
            sql_module_info = "SELECT M.ModuleID, M.Title as ModuleTitle, M.CourseID, C.Title as CourseTitle FROM Module M JOIN Course C ON M.CourseID = C.CourseID WHERE M.ModuleID = %s"
            cursor.execute(sql_module_info, (module_id,))
            module_info = cursor.fetchone()
            if not module_info:
                return redirect(url_for("admin_manage_courses"))
        except Error as e:
            error = True
            return redirect(url_for("admin_manage_courses"))
        finally:
            if cursor:
                cursor.close()
    if request.method == "POST":
        title = request.form.get("title")
        content_type = request.form.get("content_type")
        file_path = request.form.get("file_path")
        if not title or not content_type or not file_path:
            error = True
        if not error and db:
            try:
                cursor = db.cursor()
                sql_insert = "INSERT INTO Content (ModuleID, Title, ContentType, FilePath) VALUES (%s, %s, %s, %s)"
                cursor.execute(sql_insert, (module_id, title, content_type, file_path))
                db.commit()
                return redirect(url_for("admin_manage_content", module_id=module_id))
            except Error as e:
                db.rollback()
                error = True
            finally:
                if cursor:
                    cursor.close()
        elif not db:
            error = True
        if error:
            pass
    if db and not error:
        try:
            cursor = db.cursor(dictionary=True)
            cursor.execute(
                "SELECT Title, ContentType, FilePath FROM Content WHERE ModuleID = %s ORDER BY Title",
                (module_id,),
            )
            content_items = cursor.fetchall()
        except Error as e:
            error = True
        finally:
            if cursor:
                cursor.close()
    elif not db:
        error = True
    if error:
        pass
    return render_template(
        "admin/manage_content.html",
        content_items=content_items,
        module_info=module_info,
    )


@app.route(
    "/admin/content/delete/<int:module_id>/<string:content_title>", methods=["POST"]
)
@admin_required
def admin_delete_content(module_id, content_title):
    db = get_db()
    cursor = None
    error = False
    if db:
        try:
            cursor = db.cursor()
            cursor.execute(
                "DELETE FROM Content WHERE ModuleID = %s AND Title = %s",
                (module_id, content_title),
            )
            db.commit()
        except Error as e:
            db.rollback()
            error = True
        finally:
            if cursor:
                cursor.close()
    else:
        error = True
    if error:
        pass
    return redirect(url_for("admin_manage_content", module_id=module_id))


# --- Admin Student Management
@app.route("/admin/students", methods=["GET", "POST"])
@admin_required
def admin_manage_students():
    db = get_db()
    cursor = None
    students = []
    if request.method == "POST":
        fname = request.form.get("FName")
        lname = request.form.get("LName")
        mname = request.form.get("MName") or None
        email = request.form.get("email")
        password = request.form.get("password")
        error = False
        if not fname or not lname or not email or not password:
            error = True
        if not error and db:
            try:
                cursor = db.cursor()
                cursor.execute(
                    "SELECT StudentID FROM Student WHERE Email = %s", (email,)
                )
                if cursor.fetchone():
                    error = True
                else:
                    sql_insert = "INSERT INTO Student (FName, LName, MName, Email, Password, JoinDate) VALUES (%s, %s, %s, %s, %s, NOW())"
                    cursor.execute(
                        sql_insert,
                        (fname, lname, mname, email, generate_password_hash(password)),
                    )
                    db.commit()
                    return redirect(url_for("admin_manage_students"))
            except Error as e:
                db.rollback()
                error = True
            finally:
                if cursor:
                    cursor.close()
        elif not db:
            error = True
        if error:
            pass
    if db:
        try:
            cursor = db.cursor(dictionary=True)
            cursor.execute(
                "SELECT StudentID, FName, LName, Email, JoinDate FROM Student ORDER BY LName, FName"
            )
            students = cursor.fetchall()
        except Error as e:
            pass
        finally:
            if cursor:
                cursor.close()
    else:
        pass
    return render_template("admin/manage_students.html", students=students)


@app.route("/admin/students/edit/<int:student_id>", methods=["GET", "POST"])
@admin_required
def admin_edit_student(student_id):
    db = get_db()
    cursor = None
    student = None
    if not db:
        return redirect(url_for("admin_manage_students"))
    if request.method == "POST":
        fname = request.form.get("FName")
        lname = request.form.get("LName")
        mname = request.form.get("MName") or None
        email = request.form.get("email")
        error = False
        if not fname or not lname or not email:
            error = True
        if not error:
            try:
                cursor = db.cursor()
                cursor.execute(
                    "SELECT StudentID FROM Student WHERE Email = %s AND StudentID != %s",
                    (email, student_id),
                )
                if cursor.fetchone():
                    error = True
                else:
                    sql_update = "UPDATE Student SET FName=%s, LName=%s, MName=%s, Email=%s WHERE StudentID = %s"
                    cursor.execute(sql_update, (fname, lname, mname, email, student_id))
                    db.commit()
                    return redirect(url_for("admin_manage_students"))
            except Error as e:
                db.rollback()
                error = True
            finally:
                if cursor:
                    cursor.close()
        if error:
            pass
    try:
        cursor = db.cursor(dictionary=True)
        cursor.execute(
            "SELECT StudentID, FName, LName, MName, Email FROM Student WHERE StudentID = %s",
            (student_id,),
        )
        student = cursor.fetchone()
    except Error as e:
        pass
    finally:
        if cursor:
            cursor.close()
    if not student:
        return redirect(url_for("admin_manage_students"))
    return render_template(
        "admin/edit_student.html", account_layout="layouts/admin.html",
        account_title=f"Edit Student Details: {student['FName']} {student['LName']} (ID: {student_id})",
        fields_template="partials/flask_account_fields.html", button_label="Save Changes",
        account_fields=[
            ("FName", "First Name", "text", student["FName"], True),
            ("MName", "Middle Name (Optional)", "text", student["MName"] or "", False),
            ("LName", "Last Name", "text", student["LName"], True),
            ("email", "Email Address", "email", student["Email"], True),
        ],
        cancel_url=url_for("admin_manage_students"),
    )


@app.route("/admin/students/view/<int:student_id>")
@admin_required
def admin_view_student(student_id):
    db = get_db()
    cursor = None
    student = None
    enrollments = []
    all_courses = []
    error = False
    if not db:
        error = True
    else:
        try:
            cursor = db.cursor(dictionary=True)
            cursor.execute(
                "SELECT StudentID, FName, LName, MName, Email, JoinDate FROM Student WHERE StudentID = %s",
                (student_id,),
            )
            student = cursor.fetchone()
            if not student:
                return redirect(url_for("admin_manage_students"))
            sql_enroll = "SELECT C.CourseID, C.Title, E.EnrollmentDate FROM Course C JOIN Enrollment E ON C.CourseID = E.CourseID WHERE E.StudentID = %s ORDER BY C.Title"
            cursor.execute(sql_enroll, (student_id,))
            enrollments = cursor.fetchall()
            cursor.execute("SELECT CourseID, Title FROM Course ORDER BY Title")
            all_courses = cursor.fetchall()
        except Error as e:
            error = True
        finally:
            if cursor:
                cursor.close()
    if error:
        pass
    enrolled_course_ids = {e["CourseID"] for e in enrollments}
    available_courses = [
        c for c in all_courses if c["CourseID"] not in enrolled_course_ids
    ]
    return render_template(
        "admin/view_student.html",
        student=student,
        enrollments=enrollments,
        available_courses=available_courses,
    )


@app.route("/admin/students/<int:student_id>/enroll", methods=["POST"])
@admin_required
def admin_enroll_student(student_id):
    course_id = request.form.get("course_id")
    db = get_db()
    error = False
    cursor = None
    if not course_id:
        error = True
    if not error and db:
        try:
            cursor = db.cursor()
            sql_insert = "INSERT INTO Enrollment (StudentID, CourseID, EnrollmentDate) VALUES (%s, %s, NOW())"
            cursor.execute(sql_insert, (student_id, course_id))
            db.commit()
        except Error as e:
            db.rollback()
            error = True
        finally:
            if cursor:
                cursor.close()
    elif not db:
        error = True
    if error:
        pass
    return redirect(url_for("admin_view_student", student_id=student_id))


@app.route(
    "/admin/students/<int:student_id>/unenroll/<int:course_id>", methods=["POST"]
)
@admin_required
def admin_unenroll_student(student_id, course_id):
    db = get_db()
    error = False
    cursor = None
    if db:
        try:
            cursor = db.cursor()
            sql_delete = "DELETE FROM Enrollment WHERE StudentID = %s AND CourseID = %s"
            cursor.execute(sql_delete, (student_id, course_id))
            db.commit()
        except Error as e:
            db.rollback()
            error = True
        finally:
            if cursor:
                cursor.close()
    else:
        error = True
    if error:
        pass
    return redirect(url_for("admin_view_student", student_id=student_id))


# --- Admin Instructor Management
@app.route("/admin/instructors", methods=["GET", "POST"])
@admin_required
def admin_manage_instructors():
    db = get_db()
    cursor = None
    instructors = []
    if request.method == "POST":
        fname = request.form.get("FName")
        lname = request.form.get("LName")
        mname = request.form.get("MName") or None
        email = request.form.get("email")
        expertise = request.form.get("Expertise") or None
        password = request.form.get("password")
        hire_date = request.form.get("HireDate") or None
        error = False
        if not fname or not lname or not email or not password or not hire_date:
            error = True
        if not error and db:
            try:
                cursor = db.cursor()
                cursor.execute(
                    "SELECT InstructorID FROM Instructor WHERE Email = %s", (email,)
                )
                if cursor.fetchone():
                    error = True
                else:
                    sql_insert = "INSERT INTO Instructor (FName, LName, MName, Email, Expertise, Password, HireDate) VALUES (%s, %s, %s, %s, %s, %s, %s)"
                    cursor.execute(
                        sql_insert,
                        (
                            fname,
                            lname,
                            mname,
                            email,
                            expertise,
                            generate_password_hash(password),
                            hire_date,
                        ),
                    )
                    db.commit()
                    return redirect(url_for("admin_manage_instructors"))
            except Error as e:
                db.rollback()
                error = True
            finally:
                if cursor:
                    cursor.close()
        elif not db:
            error = True
        if error:
            pass
    if db:
        try:
            cursor = db.cursor(dictionary=True)
            cursor.execute(
                "SELECT InstructorID, FName, LName, Email, Expertise, HireDate FROM Instructor ORDER BY LName, FName"
            )
            instructors = cursor.fetchall()
        except Error as e:
            pass
        finally:
            if cursor:
                cursor.close()
    else:
        pass
    return render_template("admin/manage_instructors.html", instructors=instructors)


@app.route("/admin/instructors/edit/<int:instructor_id>", methods=["GET", "POST"])
@admin_required
def admin_edit_instructor(instructor_id):
    db = get_db()
    cursor = None
    instructor = None
    if not db:
        return redirect(url_for("admin_manage_instructors"))
    if request.method == "POST":
        fname = request.form.get("FName")
        lname = request.form.get("LName")
        mname = request.form.get("MName") or None
        email = request.form.get("email")
        expertise = request.form.get("Expertise") or None
        hire_date = request.form.get("HireDate") or None
        error = False
        if not fname or not lname or not email or not hire_date:
            error = True
        if not error:
            try:
                cursor = db.cursor()
                cursor.execute(
                    "SELECT InstructorID FROM Instructor WHERE Email = %s AND InstructorID != %s",
                    (email, instructor_id),
                )
                if cursor.fetchone():
                    error = True
                else:
                    sql_update = "UPDATE Instructor SET FName=%s, LName=%s, MName=%s, Email=%s, Expertise=%s, HireDate=%s WHERE InstructorID = %s"
                    cursor.execute(
                        sql_update,
                        (
                            fname,
                            lname,
                            mname,
                            email,
                            expertise,
                            hire_date,
                            instructor_id,
                        ),
                    )
                    db.commit()
                    return redirect(url_for("admin_manage_instructors"))
            except Error as e:
                db.rollback()
                error = True
            finally:
                if cursor:
                    cursor.close()
        if error:
            pass
    try:
        cursor = db.cursor(dictionary=True)
        cursor.execute(
            "SELECT * FROM Instructor WHERE InstructorID = %s", (instructor_id,)
        )
        instructor = cursor.fetchone()
    except Error as e:
        pass
    finally:
        if cursor:
            cursor.close()
    if not instructor:
        return redirect(url_for("admin_manage_instructors"))
    return render_template("admin/edit_instructor.html", instructor=instructor)


# --- Admin View Instructor and Manage Course Assignment
@app.route("/admin/instructors/view/<int:instructor_id>")
@admin_required
def admin_view_instructor(instructor_id):
    db = get_db()
    cursor = None
    instructor = None
    assigned_courses = []
    unassigned_courses = []
    error = False
    if not db:
        error = True
    else:
        try:
            cursor = db.cursor(dictionary=True)
            cursor.execute(
                "SELECT InstructorID, FName, LName, MName, Email, Expertise, HireDate FROM Instructor WHERE InstructorID = %s",
                (instructor_id,),
            )
            instructor = cursor.fetchone()
            if not instructor:
                return redirect(url_for("admin_manage_instructors"))
            cursor.execute(
                "SELECT CourseID, Title FROM Course WHERE InstructorID = %s ORDER BY Title",
                (instructor_id,),
            )
            assigned_courses = cursor.fetchall()
            cursor.execute(
                "SELECT CourseID, Title FROM Course WHERE InstructorID IS NULL ORDER BY Title"
            )
            unassigned_courses = cursor.fetchall()

        except Error as e:
            error = True
        finally:
            if cursor:
                cursor.close()
    if error:
        pass
    # Passdata to the new template
    return render_template(
        "admin/view_instructor.html",
        instructor=instructor,
        assigned_courses=assigned_courses,
        unassigned_courses=unassigned_courses,
    )


# --- Admin Assign Course to Instructor
@app.route("/admin/instructors/<int:instructor_id>/assign", methods=["POST"])
@admin_required
def admin_assign_instructor(instructor_id):
    course_id = request.form.get("course_id")
    db = get_db()
    error = False
    cursor = None
    if not course_id:
        error = True
    if not error and db:
        try:
            cursor = db.cursor()
            sql_update = "UPDATE Course SET InstructorID = %s WHERE CourseID = %s"
            cursor.execute(sql_update, (instructor_id, course_id))
            db.commit()
        except Error as e:
            db.rollback()
            error = True
        finally:
            if cursor:
                cursor.close()
    elif not db:
        error = True
    if error:
        pass
    return redirect(url_for("admin_view_instructor", instructor_id=instructor_id))


# --- Admin Unassign Course to Instructor
@app.route(
    "/admin/instructors/<int:instructor_id>/unassign/<int:course_id>", methods=["POST"]
)
@admin_required
def admin_unassign_instructor(instructor_id, course_id):
    db = get_db()
    error = False
    cursor = None
    if db:
        try:
            cursor = db.cursor()
            # Set InstructorID to NULL for the given course, only if it currently belongs to this instructor
            sql_update = "UPDATE Course SET InstructorID = NULL WHERE CourseID = %s AND InstructorID = %s"
            cursor.execute(sql_update, (course_id, instructor_id))
            db.commit()
        except Error as e:
            db.rollback()
            error = True
        finally:
            if cursor:
                cursor.close()
    else:
        error = True
    if error:
        pass
    return redirect(url_for("admin_view_instructor", instructor_id=instructor_id))


@app.cli.command("export-module")
@click.argument("module_id", type=click.IntRange(min=1))
def export_module(module_id):
    """Read one original module and its learning materials."""
    with get_db().cursor(dictionary=True) as cursor:
        cursor.execute(
            "SELECT ModuleID, CourseID, Title, Description FROM Module WHERE ModuleID = %s",
            (module_id,),
        )
        module = cursor.fetchone()
        if module is None:
            raise click.ClickException("Module not found.")
        cursor.execute(
            "SELECT Title, ContentType, FilePath FROM Content WHERE ModuleID = %s ORDER BY Title",
            (module_id,),
        )
        module["lessons"] = cursor.fetchall()
    click.echo(json.dumps(module, ensure_ascii=False))


@app.cli.command("export-enrolment")
@click.argument("enrolment_id", type=click.IntRange(min=1))
def export_enrolment(enrolment_id):
    """Export the academic fields for one original student enrolment."""
    with get_db().cursor(dictionary=True) as cursor:
        cursor.execute(
            """
            SELECT e.EnrollmentID AS enrolment_id, e.EnrollmentDate AS enrolled_on,
                   e.Role AS role, e.Status AS status, s.StudentID AS student_id,
                   s.FName AS first_name, s.LName AS last_name, s.Email AS email,
                   c.CourseID AS course_id, c.Title AS title, c.Description AS description,
                   c.StartDate AS course_start, c.EndDate AS course_end
            FROM Enrollment e
            JOIN Student s ON s.StudentID = e.StudentID
            JOIN Course c ON c.CourseID = e.CourseID
            WHERE e.EnrollmentID = %s
            """,
            (enrolment_id,),
        )
        row = cursor.fetchone()
    if row is None:
        raise click.ClickException("No matching student enrolment.")
    for field in ("enrolled_on", "course_start", "course_end"):
        if row[field] is not None:
            row[field] = row[field].isoformat()
    click.echo(json.dumps(row, ensure_ascii=False))


@app.cli.command("export-cohort")
def export_cohort():
    """Export all in-scope academic records without password hashes for reconciliation."""
    def _iso(rows):
        out = []
        for r in rows:
            item = {}
            for k, v in r.items():
                item[k] = v.isoformat() if hasattr(v, "isoformat") else v
            out.append(item)
        return out

    with get_db().cursor(dictionary=True) as cursor:
        cursor.execute("SELECT AdminID, FName, LName, Email, JoinDate FROM Admin ORDER BY AdminID")
        admins = _iso(cursor.fetchall())
        cursor.execute(
            "SELECT InstructorID, FName, LName, Email, Expertise, HireDate FROM Instructor ORDER BY InstructorID"
        )
        instructors = _iso(cursor.fetchall())
        cursor.execute("SELECT StudentID, FName, LName, Email, JoinDate FROM Student ORDER BY StudentID")
        students = _iso(cursor.fetchall())
        cursor.execute(
            "SELECT CourseID, Title, Description, StartDate, EndDate, InstructorID FROM Course ORDER BY CourseID"
        )
        courses = _iso(cursor.fetchall())
        cursor.execute(
            "SELECT EnrollmentID, EnrollmentDate, Status, Role, StudentID, CourseID FROM Enrollment ORDER BY EnrollmentID"
        )
        enrolments = _iso(cursor.fetchall())
        cursor.execute(
            "SELECT ModuleID, CourseID, Title, Description, InstructorID FROM Module ORDER BY ModuleID"
        )
        modules = _iso(cursor.fetchall())
        cursor.execute(
            "SELECT Title, ContentType, FilePath, ModuleID FROM Content ORDER BY ModuleID, Title"
        )
        contents = _iso(cursor.fetchall())
        cursor.execute("SELECT * FROM Assignment")
        assignments = _iso(cursor.fetchall())
        cursor.execute("SELECT * FROM Submission")
        submissions = _iso(cursor.fetchall())
        cursor.execute("SELECT * FROM Grade")
        grades = _iso(cursor.fetchall())
    click.echo(
        json.dumps(
            {
                "admins": admins,
                "instructors": instructors,
                "students": students,
                "courses": courses,
                "enrolments": enrolments,
                "modules": modules,
                "contents": contents,
                "assignments": assignments,
                "submissions": submissions,
                "grades": grades,
            },
            ensure_ascii=False,
        )
    )


@app.cli.command("populate-db")
def populate_db_command():
    """Populate an empty SkillSphere database with fictional review accounts."""
    populate_demo(get_db())


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5001)
