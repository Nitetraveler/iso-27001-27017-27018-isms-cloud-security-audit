\getenv key PII_KEY

BEGIN;

CREATE TEMP TABLE original_customers
ON COMMIT DROP
AS SELECT * FROM public.customer;

DO $$
BEGIN
    ASSERT (SELECT count(*) FROM original_customers) = 2;
    ASSERT (SELECT count(*) FROM public.dsr_log) = 0;
END;
$$;

INSERT INTO public.customer (
    tenant,email_hash,email_enc,full_name_enc,
    iban_enc,iban_last4,consent_marketing,retention_until
)
VALUES (
    'tenant-a',
    encode(digest('dsr-challenge@example.invalid','sha256'),'hex'),
    pgp_sym_encrypt('dsr-challenge@example.invalid', :'key','cipher-algo=aes256'),
    pgp_sym_encrypt('Synthetic DSR Subject', :'key','cipher-algo=aes256'),
    pgp_sym_encrypt('SYNTHETIC-TEST-0000', :'key','cipher-algo=aes256'),
    '0000',false,current_date+30
);

SELECT 'before_erasure|' || count(*) FROM customer;
SELECT 'first_erasure|' || erase_subject('dsr-challenge@example.invalid');
SELECT 'second_erasure|' || erase_subject('dsr-challenge@example.invalid');

DO $$
BEGIN
    ASSERT NOT EXISTS (
        SELECT * FROM original_customers
        EXCEPT SELECT * FROM public.customer
    );
    ASSERT NOT EXISTS (
        SELECT * FROM public.customer
        EXCEPT SELECT * FROM original_customers
    );
    ASSERT (
        SELECT array_agg(rows_deleted ORDER BY rows_deleted)
        FROM public.dsr_log
    ) = ARRAY[0,1];
END;
$$;

SELECT 'remaining|' || count(*) FROM customer;
SELECT 'original_records_unchanged|true';

COMMIT;
