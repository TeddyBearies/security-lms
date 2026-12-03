import hashlib

from django.conf import settings
from django.db import migrations, models


def baseline_existing_files(apps, schema_editor):
    documents = apps.get_model("lms", "Document").objects.using(
        schema_editor.connection.alias
    )
    for document in documents.iterator():
        with (settings.PRIVATE_ROOT / document.location.hex).open("rb") as stream:
            data = stream.read(5 * 1024 * 1024 + 1)
        if len(data) > 5 * 1024 * 1024 or len(data) != document.size:
            raise ValueError(
                f"Restore the trusted file for document {document.pk} before migrating."
            )
        documents.filter(pk=document.pk).update(sha256=hashlib.sha256(data).hexdigest())


class Migration(migrations.Migration):
    dependencies = [("lms", "0001_initial")]
    operations = [
        migrations.AddField(
            "document",
            "sha256",
            models.CharField(max_length=64, editable=False, null=True),
        ),
        migrations.RunPython(baseline_existing_files, migrations.RunPython.noop),
        migrations.AlterField(
            "document", "sha256", models.CharField(max_length=64, editable=False)
        ),
    ]
