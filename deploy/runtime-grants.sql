-- Run as schema owner after migrations. campusshield must be a separate non-owner role.
BEGIN;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO campusshield;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO campusshield;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO campusshield;
REVOKE UPDATE, DELETE ON lms_audit FROM campusshield;
REVOKE INSERT, UPDATE, DELETE ON django_migrations FROM campusshield;
COMMIT;
