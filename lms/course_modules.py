from django.urls import reverse

from .models import Membership


def course_modules(offering, access, can_review):
    teacher = Membership.TEACHER in access
    learner = Membership.STUDENT in access
    if not (teacher or learner or can_review):
        return []

    cards = {}
    for module in offering.coursemodule_set.all():
        cards[module.pk] = {
            "Title": module.title, "Description": module.description if teacher or learner else "",
            "lessons": [], "assignments": [],
        }
    # Older section-wide materials and assignments have no module.
    cards[None] = {"Title": "Section materials and assignments", "lessons": [], "assignments": []}
    if teacher or learner:
        contents = offering.content_set.order_by("pk")
        if not teacher:
            contents = contents.filter(published=True)
        for item in contents:
            # A module imported since we loaded the list appears on the next page view.
            if item.module_id not in cards:
                continue
            lesson = {
                "Title": item.title, "ContentType": item.get_kind_display(),
                "body": item.body, "url": item.external_url, "link_label": "View/Open",
                "draft": not item.published,
            }
            if item.document_id:
                lesson["download"] = reverse("material_file", args=[item.pk])
            if teacher:
                lesson["edit_url"] = reverse("content_edit", args=[item.pk])
            cards[item.module_id]["lessons"].append(lesson)

    for task in offering.assignment_set.order_by("deadline", "pk"):
        if task.module_id not in cards:
            continue
        cards[task.module_id]["assignments"].append({
            "title": task.title, "url": reverse("assignment", args=[task.pk]),
            "deadline": task.deadline, "maximum": task.maximum,
        })
    # A draft-only module should not reveal its heading to a student.
    return [
        card for module_id, card in cards.items()
        if card["lessons"] or card["assignments"] or (teacher and module_id is not None)
    ]
