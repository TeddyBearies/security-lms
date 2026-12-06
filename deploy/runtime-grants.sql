-- Run as the schema owner after migrations. `campusshield` must be a non-owner runtime role.
BEGIN;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO campusshield;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO campusshield;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO campusshield;

-- Keep the audit table append-only so the web app can never edit or erase history.
REVOKE UPDATE, DELETE, TRUNCATE ON lms_audit FROM campusshield;

-- Course modules are seeded/managed offline by the schema owner, not edited by the web app.
REVOKE INSERT, UPDATE, DELETE ON lms_coursemodule FROM campusshield;

-- Prevent the web runtime from modifying Django's migration history.
REVOKE INSERT, UPDATE, DELETE ON django_migrations FROM campusshield;

-- Keep the read-only backup account in sync whenever new migrations add tables.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'campusshield_backup') THEN
        GRANT USAGE ON SCHEMA public TO campusshield_backup;
        GRANT SELECT ON ALL TABLES IN SCHEMA public TO campusshield_backup;
        GRANT SELECT ON ALL SEQUENCES IN SCHEMA public TO campusshield_backup;
    END IF;
END
$$;
COMMIT;
