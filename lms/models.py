"""Database models for CampusShield LMS."""

from django.contrib.auth.models import AbstractUser
from django.core.validators import MinValueValidator, URLValidator
from django.db import models
from django.utils import timezone

from .security.encryption import EncryptedTextField


class Department(models.Model):
    name = models.CharField(max_length=100, unique=True)

    def __str__(self):
        return self.name


class Account(AbstractUser):
    ROLE_STUDENT = "ROLE_STUDENT"
    ROLE_FACULTY = "ROLE_FACULTY"
    ROLE_APPROVER = "ROLE_APPROVER"
    ROLE_ADMIN = "ROLE_ADMIN"

    ROLE_CHOICES = (
        (ROLE_STUDENT, "Student"),
        (ROLE_FACULTY, "Faculty"),
        (ROLE_APPROVER, "Department Manager / Approver"),
        (ROLE_ADMIN, "IT Administrator"),
    )

    department = models.ForeignKey(
        Department, null=True, blank=True, on_delete=models.PROTECT
    )
    role = models.CharField(
        max_length=20, choices=ROLE_CHOICES, default=ROLE_STUDENT
    )
    correction_requested_at = models.DateTimeField(null=True, editable=False)
    administrator = models.BooleanField(default=False)
    manager = models.BooleanField(default=False)
    audit_reader = models.BooleanField(default=False)

    # Track privacy anonymisation requests and completions.
    erasure_requested_at = models.DateTimeField(null=True, blank=True)
    anonymized_at = models.DateTimeField(null=True, blank=True)

    @property
    def department_manager(self):
        return (
            (self.manager or self.role == self.ROLE_APPROVER)
            and self.department_id is not None
        )

    @property
    def effective_role(self):
        """Return the highest-level role label for this account."""
        if self.administrator:
            return self.ROLE_ADMIN
        if self.manager:
            return self.ROLE_APPROVER
        if self.role == self.ROLE_FACULTY:
            return self.ROLE_FACULTY
        if self.membership_set.filter(
            status=Membership.ACTIVE, role=Membership.TEACHER
        ).exists():
            return self.ROLE_FACULTY
        return self.ROLE_STUDENT

    def sync_role_from_flags(self):
        """Keep the role label aligned with the administrator and manager flags."""
        if self.administrator:
            self.role = self.ROLE_ADMIN
        elif self.manager:
            self.role = self.ROLE_APPROVER
        elif self.role in {self.ROLE_ADMIN, self.ROLE_APPROVER}:
            # When admin or manager access is removed, fall back to a regular account.
            self.role = self.ROLE_STUDENT

    def save(self, *args, **kwargs):
        # If someone creates or updates an account using `role=ROLE_ADMIN` or
        # `role=ROLE_APPROVER`, turn on the matching flag so checks stay consistent.
        update_fields = kwargs.get("update_fields")
        if update_fields is None:
            if self.role == self.ROLE_ADMIN and not self.administrator:
                self.administrator = True
            elif self.role == self.ROLE_APPROVER and not self.manager:
                self.manager = True
            self.sync_role_from_flags()
        else:
            # When saving specific columns (for example from the staff access form),
            # also update `role` if a privilege flag changed.
            changed_fields = set(update_fields)
            if changed_fields & {"administrator", "manager"}:
                self.sync_role_from_flags()
                changed_fields.add("role")
                kwargs["update_fields"] = list(changed_fields)
        super().save(*args, **kwargs)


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
    ACTIVE = "active"
    WITHDRAWN = "withdrawn"
    STUDENT = "student"
    TEACHER = "teacher"
    EXAMINER = "examiner"
    SUMMARY = "summary"
    ROLES = (
        (STUDENT, "Student"),
        (TEACHER, "Teacher"),
        (EXAMINER, "Examiner"),
        (SUMMARY, "Summary"),
    )

    account = models.ForeignKey(Account, on_delete=models.CASCADE)
    offering = models.ForeignKey(Offering, on_delete=models.CASCADE)
    role = models.CharField(max_length=12, choices=ROLES)
    status = models.CharField(
        max_length=9,
        choices=[(ACTIVE, "Active"), (WITHDRAWN, "Withdrawn")],
        default=ACTIVE,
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


class Document(models.Model):
    UNKNOWN = "unknown"
    CLEAN = "clean"

    owner = models.ForeignKey(Account, on_delete=models.PROTECT)
    # Random UUID used as the filename inside PRIVATE_ROOT so real filenames stay off disk.
    location = models.UUIDField(unique=True)
    sha256 = models.CharField(max_length=64, editable=False)
    size = models.PositiveIntegerField()
    file_type = models.CharField(max_length=120, blank=True)
    scan_status = models.CharField(
        max_length=7,
        choices=[(UNKNOWN, "Unrecorded"), (CLEAN, "Clean")],
        default=UNKNOWN,
    )
    created = models.DateTimeField(auto_now_add=True)


class CourseModule(models.Model):
    offering = models.ForeignKey(Offering, on_delete=models.CASCADE)
    # Controls display order inside an offering (kept as `source_id` for existing DB compatibility).
    source_id = models.PositiveIntegerField()
    title = models.CharField(max_length=255)
    description = models.TextField(blank=True)

    class Meta:
        unique_together = (("offering", "source_id"),)
        ordering = ["source_id"]

    def __str__(self):
        return self.title


class Content(models.Model):
    module = models.ForeignKey(
        CourseModule, null=True, blank=True, on_delete=models.PROTECT
    )
    external_url = models.URLField(
        blank=True, max_length=2048, validators=[URLValidator(schemes=["https"])]
    )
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
    module = models.ForeignKey(
        CourseModule, null=True, blank=True, on_delete=models.PROTECT
    )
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
    """Multi-stage grade approval workflow with version checking to avoid overwrites."""

    DRAFT = "DRAFT"
    SUBMITTED = "SUBMITTED"
    APPROVED_LOCKED = "APPROVED_LOCKED"
    PUBLISHED = "PUBLISHED"

    STATUS_CHOICES = (
        (DRAFT, "Draft"),
        (SUBMITTED, "Submitted for approval"),
        (APPROVED_LOCKED, "Approved and locked"),
        (PUBLISHED, "Published to student"),
    )

    submission = models.OneToOneField(Submission, on_delete=models.PROTECT)
    marker = models.ForeignKey(Account, on_delete=models.PROTECT)
    mark = models.PositiveIntegerField()
    # Encrypted with AES-256-GCM before it hits PostgreSQL.
    feedback = EncryptedTextField(max_length=5000, blank=True, default="")
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default=DRAFT)
    published = models.BooleanField(default=False)
    approved_by = models.ForeignKey(
        Account,
        null=True,
        blank=True,
        related_name="approved_grades",
        on_delete=models.PROTECT,
    )
    approved_at = models.DateTimeField(null=True, blank=True)
    # Incremented on every save so two people editing at the same time don't overwrite each other.
    version = models.PositiveIntegerField(default=1)

    @property
    def is_locked(self):
        return self.status in {self.APPROVED_LOCKED, self.PUBLISHED}

    def save(self, *args, **kwargs):
        # Status is the source of truth; only published grades are shown to students.
        self.published = self.status == self.PUBLISHED
        super().save(*args, **kwargs)


class AuthRateLimit(models.Model):
    """Tracks failed recovery attempts inside a 15-minute sliding window."""

    key = models.CharField(max_length=255, unique=True)
    failures = models.PositiveIntegerField(default=0)
    window_start = models.DateTimeField(default=timezone.now)
    locked_until = models.DateTimeField(null=True, blank=True)


class BackupStatus(models.Model):
    """Latest backup verification record shown on the audit dashboard."""

    checked_at = models.DateTimeField(default=timezone.now)
    archive_sha256 = models.CharField(max_length=64)
    status = models.CharField(max_length=20, default="VERIFIED")
    rpo_hours = models.FloatField(default=24.0)
    rto_seconds = models.FloatField(default=0.0)
    notes = models.CharField(max_length=255, blank=True, default="")


class Audit(models.Model):
    """Append-only audit log (UPDATE, DELETE, and TRUNCATE are revoked in PostgreSQL)."""

    created = models.DateTimeField(auto_now_add=True)
    actor = models.CharField(max_length=150, blank=True)
    role = models.CharField(max_length=32, blank=True, default="")
    event = models.CharField(max_length=64)
    record = models.CharField(max_length=100, blank=True)
    ip_address = models.CharField(max_length=64, blank=True, default="")
    outcome = models.CharField(max_length=20, blank=True, default="SUCCESS")
    details = models.JSONField(default=dict, blank=True)

    def as_structured_dict(self):
        """Convert this row into a JSON-friendly dictionary for logs and exports."""
        return {
            "timestamp": self.created.isoformat() if self.created else None,
            "actor_id": self.actor,
            "role": self.role,
            "action": self.event,
            "resource_id": self.record,
            "ip": self.ip_address,
            "outcome": self.outcome,
            "details": self.details or {},
        }
