"""Database models for Simpsons University Secure LMS (SRS-KH6000CMD-ENT-v3.0)."""

from django.contrib.auth.models import AbstractUser
from django.core.validators import MinValueValidator, URLValidator
from django.db import models
from django.utils import timezone

from .security import EncryptedTextField


class Department(models.Model):
    name = models.CharField(max_length=100, unique=True)

    def __str__(self):
        return self.name


class Account(AbstractUser):
    ROLE_STUDENT = "ROLE_STUDENT"
    ROLE_FACULTY = "ROLE_FACULTY"
    ROLE_APPROVER = "ROLE_APPROVER"
    ROLE_ADMIN = "ROLE_ADMIN"
    SERVICE_ACCOUNT = "SERVICE_ACCOUNT"

    ROLE_CHOICES = (
        (ROLE_STUDENT, "Student"),
        (ROLE_FACULTY, "Faculty"),
        (ROLE_APPROVER, "Approver (Head of Department)"),
        (ROLE_ADMIN, "Administrator (CISO / SysAdmin)"),
        (SERVICE_ACCOUNT, "Service Account"),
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

    # Column-level AES-256-GCM encrypted PII (M07-02)
    national_id = EncryptedTextField(blank=True, default="")
    phone_number = EncryptedTextField(blank=True, default="")
    disciplinary_notes = EncryptedTextField(blank=True, default="")

    # GDPR Right to Erasure tracking (M07-04)
    erasure_requested_at = models.DateTimeField(null=True, blank=True)
    anonymized_at = models.DateTimeField(null=True, blank=True)

    @property
    def department_manager(self):
        # Department managers and ROLE_APPROVER share department-scoped authority.
        return (
            (self.manager or self.role == self.ROLE_APPROVER)
            and self.department_id is not None
        )

    @property
    def effective_role(self):
        # Keep the enterprise role aligned with legacy boolean privilege flags.
        if self.role == self.SERVICE_ACCOUNT:
            return self.SERVICE_ACCOUNT
        if self.administrator or self.role == self.ROLE_ADMIN:
            return self.ROLE_ADMIN
        if self.manager or self.role == self.ROLE_APPROVER:
            return self.ROLE_APPROVER
        if self.role == self.ROLE_FACULTY:
            return self.ROLE_FACULTY
        if self.membership_set.filter(
            status=Membership.ACTIVE, role=Membership.TEACHER
        ).exists():
            return self.ROLE_FACULTY
        return self.ROLE_STUDENT

    def save(self, *args, **kwargs):
        # Sync explicit role with boolean flags so both old and new checks agree.
        if self.role == self.ROLE_ADMIN and not self.administrator:
            self.administrator = True
        elif self.administrator and self.role == self.ROLE_STUDENT:
            self.role = self.ROLE_ADMIN
        if self.role == self.ROLE_APPROVER and not self.manager:
            self.manager = True
        elif self.manager and self.role == self.ROLE_STUDENT and not self.administrator:
            self.role = self.ROLE_APPROVER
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
    ACTIVE, WITHDRAWN = "active", "withdrawn"
    STUDENT, TEACHER, EXAMINER, SUMMARY = "student", "teacher", "examiner", "summary"
    ROLES = tuple(
        (role, role.title()) for role in (STUDENT, TEACHER, EXAMINER, SUMMARY)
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
    UNKNOWN, CLEAN = "unknown", "clean"
    owner = models.ForeignKey(Account, on_delete=models.PROTECT)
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
    """Multi-stage grade approval state machine with optimistic concurrency (M03-03, M03-04)."""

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
    # Feedback is encrypted at rest with AES-256-GCM (M07-02).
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
    # Bumped on every edit so two people editing at once don't overwrite each other.
    version = models.PositiveIntegerField(default=1)

    @property
    def is_locked(self):
        return self.status in {self.APPROVED_LOCKED, self.PUBLISHED}

    def save(self, *args, **kwargs):
        # Keep the legacy `published` boolean and the workflow `status` in sync.
        if self.status == self.PUBLISHED:
            self.published = True
        elif self.published and self.status == self.DRAFT:
            self.status = self.PUBLISHED
        else:
            self.published = False
        super().save(*args, **kwargs)


class RefreshTokenFamily(models.Model):
    """Tracks one login session's chain of rotated refresh tokens (M06-04)."""

    family_id = models.UUIDField(primary_key=True)
    account = models.ForeignKey(Account, on_delete=models.CASCADE)
    device_hash = models.CharField(max_length=64)
    created_at = models.DateTimeField(auto_now_add=True)
    last_activity_at = models.DateTimeField(default=timezone.now)
    expires_at = models.DateTimeField()
    revoked = models.BooleanField(default=False)


class RefreshTokenRecord(models.Model):
    """One single-use refresh token inside a RefreshTokenFamily."""

    family = models.ForeignKey(
        RefreshTokenFamily, related_name="tokens", on_delete=models.CASCADE
    )
    token_hash = models.CharField(max_length=64, unique=True)
    access_jti = models.CharField(max_length=64, blank=True, default="")
    used = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)


class RevokedToken(models.Model):
    """Deny-list of revoked JWT access-token IDs (`jti`) checked on every API call (M06-04)."""

    jti = models.CharField(max_length=64, unique=True)
    account = models.ForeignKey(
        Account, null=True, blank=True, on_delete=models.CASCADE
    )
    revoked_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()


class AuthRateLimit(models.Model):
    """Sliding-window rate limiter with exponential backoff for auth endpoints (M08-02)."""

    key = models.CharField(max_length=255, unique=True)
    failures = models.PositiveIntegerField(default=0)
    window_start = models.DateTimeField(default=timezone.now)
    locked_until = models.DateTimeField(null=True, blank=True)


class TranscriptRecord(models.Model):
    """Stores verifiable digests of Ed25519-signed student transcripts (M04-02 P3)."""

    verification_id = models.UUIDField(unique=True)
    student = models.ForeignKey(Account, on_delete=models.PROTECT)
    payload_sha256 = models.CharField(max_length=64)
    signature = models.TextField()
    issued_at = models.DateTimeField(auto_now_add=True)


class BackupStatus(models.Model):
    """Latest verified 3-2-1 backup telemetry displayed on the CISO dashboard (M10-02)."""

    checked_at = models.DateTimeField(default=timezone.now)
    archive_sha256 = models.CharField(max_length=64)
    status = models.CharField(max_length=20, default="VERIFIED")
    rpo_hours = models.FloatField(default=24.0)
    rto_seconds = models.FloatField(default=2.15)
    notes = models.CharField(max_length=255, blank=True, default="")


class Audit(models.Model):
    """Append-only structured audit log (M10-01)."""

    created = models.DateTimeField(auto_now_add=True)
    actor = models.CharField(max_length=150, blank=True)
    role = models.CharField(max_length=32, blank=True, default="")
    event = models.CharField(max_length=64)
    record = models.CharField(max_length=100, blank=True)
    ip_address = models.CharField(max_length=64, blank=True, default="")
    outcome = models.CharField(max_length=20, blank=True, default="SUCCESS")
    details = models.JSONField(default=dict, blank=True)

    def as_structured_dict(self):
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
