from django.contrib.auth.models import AbstractUser
from django.core.validators import MinValueValidator, URLValidator
from django.db import models
from django.utils import timezone


class Department(models.Model):
    name = models.CharField(max_length=100, unique=True)

    def __str__(self):
        return self.name


class Account(AbstractUser):
    department = models.ForeignKey(
        Department, null=True, blank=True, on_delete=models.PROTECT
    )
    correction_requested_at = models.DateTimeField(null=True, editable=False)
    administrator = models.BooleanField(default=False)
    manager = models.BooleanField(default=False)
    audit_reader = models.BooleanField(default=False)

    @property
    def department_manager(self):
        return self.manager and self.department_id is not None


class Course(models.Model):
    department = models.ForeignKey(Department, on_delete=models.PROTECT)
    code = models.CharField(max_length=20, unique=True)
    title = models.CharField(max_length=150)
    description = models.TextField(max_length=10000, blank=True)

    def __str__(self):
        return f"{self.code} · {self.title}"


class Offering(models.Model):
    course = models.ForeignKey(Course, on_delete=models.PROTECT)
    section = models.CharField(
        max_length=60, help_text="Term and section, e.g. Autumn 2026 / A"
    )

    class Meta:
        unique_together = (("course", "section"),)

    def __str__(self):
        return f"{self.course} ({self.section})"


class Membership(models.Model):
    ACTIVE, WITHDRAWN = "active", "withdrawn"
    STUDENT, TEACHER, EXAMINER, SUMMARY = "student", "teacher", "examiner", "summary"
    ROLES = tuple(
        (role, role.title()) for role in (STUDENT, TEACHER, EXAMINER, SUMMARY)
    )
    account = models.ForeignKey(Account, on_delete=models.CASCADE)
    offering = models.ForeignKey(Offering, on_delete=models.CASCADE)
    role = models.CharField(max_length=12, choices=ROLES)
    status = models.CharField(
        max_length=9, choices=[(ACTIVE, "Active"), (WITHDRAWN, "Withdrawn")], default=ACTIVE
    )
    started_at = models.DateTimeField(default=timezone.now, null=True)
    ended_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["account", "offering", "role"],
                condition=models.Q(status="active"),
                name="lms_one_active_grant",
            ),
            models.CheckConstraint(
                condition=(
                    models.Q(status="active", ended_at__isnull=True)
                    | models.Q(status="withdrawn", ended_at__isnull=False)
                ),
                name="lms_grant_status_matches_end",
            ),
        ]


class ImportedEnrolment(models.Model):
    # Keep the original IDs so importing a second course finds the same learner.
    source_enrolment_id = models.PositiveIntegerField(primary_key=True)
    source_student_id = models.PositiveIntegerField(db_index=True)
    source_course_id = models.PositiveIntegerField(db_index=True)
    enrolled_on = models.DateField()
    membership = models.OneToOneField(Membership, on_delete=models.PROTECT)


class Document(models.Model):
    UNKNOWN, CLEAN = "unknown", "clean"
    owner = models.ForeignKey(Account, on_delete=models.PROTECT)
    location = models.UUIDField(unique=True)
    sha256 = models.CharField(max_length=64, editable=False)
    size = models.PositiveIntegerField()
    file_type = models.CharField(max_length=64, blank=True)
    scan_status = models.CharField(
        max_length=7, choices=[(UNKNOWN, "Unrecorded"), (CLEAN, "Clean")], default=UNKNOWN
    )
    created = models.DateTimeField(auto_now_add=True)


class CourseModule(models.Model):
    offering = models.ForeignKey(Offering, on_delete=models.CASCADE)
    source_id = models.PositiveIntegerField()
    title = models.CharField(max_length=255)
    description = models.TextField(blank=True)

    class Meta:
        unique_together = (("offering", "source_id"),)
        ordering = ["source_id"]

    def __str__(self):
        return self.title


class Content(models.Model):
    module = models.ForeignKey(CourseModule, null=True, blank=True, on_delete=models.PROTECT)
    external_url = models.URLField(blank=True, max_length=2048, validators=[URLValidator(schemes=["https"])])
    offering = models.ForeignKey(Offering, on_delete=models.CASCADE)
    kind = models.CharField(
        max_length=16,
        choices=[("material", "Material"), ("announcement", "Announcement")],
    )
    title = models.CharField(max_length=150)
    body = models.TextField(max_length=10000, blank=True)
    published = models.BooleanField(default=False)
    document = models.ForeignKey(
        Document, null=True, blank=True, on_delete=models.PROTECT
    )


class Assignment(models.Model):
    module = models.ForeignKey(CourseModule, null=True, blank=True, on_delete=models.PROTECT)
    offering = models.ForeignKey(Offering, on_delete=models.CASCADE)
    title = models.CharField(max_length=150)
    instructions = models.TextField(max_length=10000)
    deadline = models.DateTimeField()
    maximum = models.PositiveIntegerField(validators=[MinValueValidator(1)])

    def __str__(self):
        return self.title


class Submission(models.Model):
    assignment = models.ForeignKey(Assignment, on_delete=models.PROTECT)
    student = models.ForeignKey(Account, on_delete=models.PROTECT)
    document = models.OneToOneField(Document, on_delete=models.PROTECT)
    updated = models.DateTimeField(auto_now=True)

    class Meta:
        unique_together = (("assignment", "student"),)


class Grade(models.Model):
    submission = models.OneToOneField(Submission, on_delete=models.PROTECT)
    marker = models.ForeignKey(Account, on_delete=models.PROTECT)
    mark = models.PositiveIntegerField()
    feedback = models.TextField(max_length=5000)
    published = models.BooleanField(default=False)


class Audit(models.Model):
    created = models.DateTimeField(auto_now_add=True)
    actor = models.CharField(max_length=150, blank=True)
    event = models.CharField(max_length=64)
    record = models.CharField(max_length=100, blank=True)
