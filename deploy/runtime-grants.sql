-- Run as schema owner after migrations. campusshield must be a separate non-owner role.
BEGIN;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO campusshield;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO campusshield;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO campusshield;
REVOKE UPDATE, DELETE ON lms_audit FROM campusshield;
-- The import runs as the migration owner. The web process never changes source mappings or modules.
REVOKE INSERT, UPDATE, DELETE ON lms_importedenrolment FROM campusshield;
REVOKE INSERT, UPDATE, DELETE ON lms_coursemodule FROM campusshield;
REVOKE INSERT, UPDATE, DELETE ON django_migrations FROM campusshield;
-- Keep the dedicated read-only backup role aligned after new migrations add tables.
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
