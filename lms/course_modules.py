"""Build the grouped list of modules, materials, and assignments for a course page."""

from django.urls import reverse

from .models import Membership


def course_modules(offering, access, can_review):
    """Group course materials and assignments under their modules for display."""
    is_teacher = Membership.TEACHER in access
    is_student = Membership.STUDENT in access
    if not (is_teacher or is_student or can_review):
        return []

    cards = {}
    for module in offering.coursemodule_set.all():
        cards[module.pk] = {
            "title": module.title,
            "description": module.description if (is_teacher or is_student) else "",
            "lessons": [],
            "assignments": [],
        }

    # Materials or assignments that belong to the whole section (no module) go in one bucket.
    cards[None] = {
        "title": "Section materials and assignments",
        "description": "",
        "lessons": [],
        "assignments": [],
    }

    if is_teacher or is_student:
        contents = offering.content_set.order_by("pk")
        if not is_teacher:
            contents = contents.filter(published=True)
        for item in contents:
            if item.module_id not in cards:
                continue
            lesson = {
                "title": item.title,
                "kind": item.get_kind_display(),
                "body": item.body,
                "url": item.external_url,
                "draft": not item.published,
            }
            if item.document_id:
                lesson["download_url"] = reverse("material_file", args=[item.pk])
            if is_teacher:
                lesson["edit_url"] = reverse("content_edit", args=[item.pk])
            cards[item.module_id]["lessons"].append(lesson)

    for task in offering.assignment_set.order_by("deadline", "pk"):
        if task.module_id not in cards:
            continue
        cards[task.module_id]["assignments"].append(
            {
                "title": task.title,
                "url": reverse("assignment", args=[task.pk]),
                "deadline": task.deadline,
                "maximum": task.maximum,
            }
        )

    # Hide empty or draft-only modules from students so unpublished headings don't leak.
    visible_cards = []
    for module_id, card in cards.items():
        has_items = bool(card["lessons"] or card["assignments"])
        if has_items or (is_teacher and module_id is not None):
            visible_cards.append(card)
    return visible_cards
