"""Fictional records for exploring the restored SkillSphere screens locally."""

import os
import secrets

import click
from werkzeug.security import generate_password_hash


def populate_demo(db):
    """Load one connected set of records as a single transaction."""
    password = generate_password_hash(
        os.environ.get("SKILLSPHERE_DEMO_PASSWORD") or secrets.token_urlsafe(24)
    )
    with db.cursor() as cursor:
        cursor.execute("""
            SELECT EXISTS(SELECT 1 FROM Admin) OR EXISTS(SELECT 1 FROM Instructor)
                OR EXISTS(SELECT 1 FROM Student) OR EXISTS(SELECT 1 FROM Course)
        """)
        if cursor.fetchone()[0]:
            raise click.ClickException(
                "Demo data requires an empty SkillSphere database."
            )

        try:
            cursor.execute(
                """
                INSERT INTO Admin (FName, LName, Email, Password, JoinDate)
                VALUES ('Alex', 'Morgan', 'admin@example.test', %s, '2025-08-01')
            """,
                (password,),
            )
            cursor.execute(
                """
                INSERT INTO Instructor (InstructorID, FName, LName, Email, Expertise, Password, HireDate)
                VALUES (1, 'Sam', 'Lee', 'instructor@example.test', 'Computing', %s, '2025-08-01')
            """,
                (password,),
            )
            cursor.executemany(
                """
                INSERT INTO Student (StudentID, FName, LName, Email, Password, JoinDate)
                VALUES (%s, %s, %s, %s, %s, '2025-09-01')
            """,
                [
                    (1, "Ada", "Brooks", "student@example.test", password),
                    (2, "Leo", "Reed", "leo@example.test", password),
                ],
            )
            cursor.executemany(
                """
                INSERT INTO Course (CourseID, Title, Description, InstructorID, StartDate, EndDate)
                VALUES (%s, %s, %s, %s, '2025-09-01', '2025-12-15')
            """,
                [
                    (
                        1,
                        "Database Design",
                        "Model a relational database and use SQL to answer questions about its records.",
                        1,
                    ),
                    (
                        2,
                        "Web Development",
                        "Build accessible pages with HTML and CSS.",
                        1,
                    ),
                    (
                        3,
                        "Introduction to Programming",
                        "Practice problem solving with small programs.",
                        None,
                    ),
                ],
            )
            cursor.executemany(
                """
                INSERT INTO Module (ModuleID, CourseID, Title, Description) VALUES (%s, %s, %s, %s)
            """,
                [
                    (
                        1,
                        1,
                        "Module 1: Entities and Relationships",
                        "Identify entities and describe how their records relate to each other.",
                    ),
                    (
                        2,
                        1,
                        "Module 2: Working with SQL",
                        "Read data from related tables using a join.",
                    ),
                    (
                        3,
                        2,
                        "Module 1: Structuring a Page",
                        "Use semantic HTML to describe the structure of a web page.",
                    ),
                ],
            )
            cursor.executemany(
                """
                INSERT INTO Content (ModuleID, Title, ContentType, FilePath) VALUES (%s, %s, %s, %s)
            """,
                [
                    (
                        1,
                        "Choosing a primary key",
                        "Reading",
                        "A primary key identifies one record. A student ID can stay the same even when a student changes their name.",
                    ),
                    (
                        1,
                        "Relational database concepts",
                        "Link",
                        "https://www.postgresql.org/docs/current/tutorial-concepts.html",
                    ),
                    (
                        2,
                        "Joining two tables",
                        "Reading",
                        "Match each enrollment to its course using CourseID. One course can appear in many enrollment records.",
                    ),
                    (
                        3,
                        "Headings and landmarks",
                        "Text",
                        "Use a descriptive main heading for the page and a navigation element for its primary links.",
                    ),
                ],
            )
            cursor.executemany(
                """
                INSERT INTO Enrollment (StudentID, CourseID, EnrollmentDate) VALUES (1, %s, '2025-09-01')
            """,
                [(1,), (2,)],
            )
            db.commit()
        except Exception:
            db.rollback()
            raise
    click.echo("SkillSphere demo accounts and courses are ready.")
