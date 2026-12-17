BEGIN;

CREATE TABLE public.dsr_log (
    email_hash text NOT NULL
        CHECK (email_hash ~ '^[0-9a-f]{64}$'),
    erased_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    rows_deleted integer NOT NULL CHECK (rows_deleted >= 0)
);

CREATE FUNCTION public.erase_subject(email text)
RETURNS integer
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog
AS $$
DECLARE
    subject_hash text;
    deleted_count integer;
BEGIN
    IF email IS NULL OR btrim(email) = '' THEN
        RAISE EXCEPTION 'Email must not be empty';
    END IF;

    subject_hash := encode(public.digest(email, 'sha256'), 'hex');

    DELETE FROM public.customer
    WHERE email_hash = subject_hash;

    GET DIAGNOSTICS deleted_count = ROW_COUNT;

    INSERT INTO public.dsr_log(email_hash, rows_deleted)
    VALUES (subject_hash, deleted_count);

    RETURN deleted_count;
END;
$$;

REVOKE ALL ON public.dsr_log
FROM PUBLIC, app_writer, support_ro;

REVOKE ALL ON FUNCTION public.erase_subject(text)
FROM PUBLIC, app_writer, support_ro;

COMMIT;
