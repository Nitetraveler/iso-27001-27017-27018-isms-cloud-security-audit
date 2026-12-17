\getenv app_password APP_PASSWORD
\getenv support_password SUPPORT_PASSWORD

BEGIN;

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE customer (
    id serial PRIMARY KEY,
    tenant text NOT NULL,
    email_hash text NOT NULL,
    email_enc bytea NOT NULL,
    full_name_enc bytea NOT NULL,
    iban_enc bytea NOT NULL,
    iban_last4 text NOT NULL,
    consent_marketing boolean NOT NULL DEFAULT false,
    retention_until date NOT NULL
);

CREATE ROLE app_writer LOGIN PASSWORD :'app_password';
CREATE ROLE support_ro LOGIN PASSWORD :'support_password';

REVOKE ALL ON customer FROM PUBLIC;

GRANT INSERT, SELECT, DELETE
ON customer TO app_writer;

GRANT USAGE
ON SEQUENCE customer_id_seq TO app_writer;

CREATE VIEW customer_support AS
SELECT
    id,
    tenant,
    'IBAN ****' || iban_last4 AS iban_masked,
    left(email_hash, 8) || '...' AS email_ref,
    retention_until
FROM customer;

REVOKE ALL ON customer FROM support_ro;

GRANT SELECT ON customer_support TO support_ro;

CREATE FUNCTION purge_expired_pii()
RETURNS integer
LANGUAGE plpgsql
AS $$
DECLARE
    n integer;
BEGIN
    DELETE FROM customer
    WHERE retention_until < current_date;

    GET DIAGNOSTICS n = ROW_COUNT;
    RETURN n;
END;
$$;

REVOKE ALL ON FUNCTION purge_expired_pii() FROM PUBLIC;

COMMIT;
