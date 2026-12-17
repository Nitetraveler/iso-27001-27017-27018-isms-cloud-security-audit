\getenv key PII_KEY

INSERT INTO customer (
    tenant,
    email_hash,
    email_enc,
    full_name_enc,
    iban_enc,
    iban_last4,
    consent_marketing,
    retention_until
)
SELECT
    t.tenant,
    encode(digest(t.email,'sha256'),'hex'),
    pgp_sym_encrypt(t.email, :'key', 'cipher-algo=aes256'),
    pgp_sym_encrypt(t.name, :'key', 'cipher-algo=aes256'),
    pgp_sym_encrypt(t.iban, :'key', 'cipher-algo=aes256'),
    right(t.iban,4),
    t.consent,
    t.keep_until
FROM (
    VALUES
    (
        'tenant-a',
        'alice@merchant-a.example',
        'Alice Example',
        'DE89370400440532013000',
        true,
        current_date + 365
    ),
    (
        'tenant-a',
        'bob@merchant-a.example',
        'Bob Example',
        'GB29NWBK60161331926819',
        false,
        current_date + 365
    ),
    (
        'tenant-b',
        'carol@merchant-b.example',
        'Carol Example',
        'FR1420041010050500013M02606',
        false,
        current_date - 1
    ),
    (
        'tenant-b',
        'dave@merchant-b.example',
        'Dave Example',
        'NL91ABNA0417164300',
        true,
        current_date - 30
    )
) AS t(tenant,email,name,iban,consent,keep_until);
