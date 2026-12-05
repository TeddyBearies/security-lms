import json
from pathlib import Path

from django.core.exceptions import ValidationError
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from lms.models import Content, CourseModule, ImportedEnrolment, Offering


class Command(BaseCommand):
    help = "Copy an original module into its mapped section for teacher review."

    def add_arguments(self, parser):
        parser.add_argument("export", type=Path)
        parser.add_argument("--offering", required=True, type=int)

    @transaction.atomic
    def handle(self, export, offering, **options):
        try:
            section = Offering.objects.select_for_update().get(pk=offering)
            source = json.loads(export.read_text(encoding="utf-8"))
            for key in ("ModuleID", "CourseID"):
                if type(source[key]) is not int or source[key] < 1:
                    raise CommandError(f"Invalid source ID in {key}.")
            mapped = ImportedEnrolment.objects.filter(
                membership__offering=section, source_course_id=source["CourseID"]
            )
            if not mapped.exists():
                raise CommandError("This section is not mapped to the original course.")
            source_id = source["ModuleID"]
            if CourseModule.objects.filter(offering=section, source_id=source_id).exists():
                self.stdout.write("Already imported. Existing lessons and publication choices were preserved.")
                return
            module = CourseModule(
                offering=section, source_id=source_id,
                title=source["Title"], description=source["Description"] or "",
            )
            module.full_clean()
            module.save()
            for lesson in source["lessons"]:
                self.copy_lesson(section, module, lesson)
        except (Offering.DoesNotExist, OSError, ValueError, TypeError, KeyError, ValidationError) as error:
            raise CommandError(f"Could not import the module: {error}") from error
        self.stdout.write(f"Imported module {module.pk} with {len(source['lessons'])} draft items.")

    def copy_lesson(self, section, module, lesson):
        kind = lesson["ContentType"].strip().lower()
        value = lesson["FilePath"]
        if not isinstance(value, str) or not value.strip():
            raise CommandError(f"Missing content for {lesson['Title']}.")
        item = Content(offering=section, module=module, title=lesson["Title"], kind="material")
        if kind in ("text", "reading", "announcement"):
            item.body = value
            if kind == "announcement":
                item.kind = "announcement"
        elif kind in ("link", "url", "video", "external tool"):
            item.external_url = value
        else:
            raise CommandError(f"Review the original {kind} item before importing this module.")
        # The original records have no publication flag. A teacher reviews them first.
        item.full_clean()
        item.save()
