# Authenticated APPEND payloads (lab VM)

The three EFI_VARIABLE_AUTHENTICATION_2 payloads written between the boots of `../tcglog/` (the same lab VM, OVMF with
Secure Boot on), signed with throwaway lab test keys. Only public data: a test certificate, a PKCS7 signature and the
signature lists. Used by `foil-efivar-test.c` together with the db/dbx data and the TPM PCR 7 of `../tcglog/`.

| file | written | between the boots |
|---|---|---|
| dbx-append.auth | APPEND to dbx, one new entry | ovmf-base -> ovmf-dbx-append, and again ovmf-dbx-append -> ovmf-dbx-dedup-full |
| dbx-partial.auth | APPEND to dbx, one entry already there and one new | ovmf-dbx-dedup-full -> ovmf-dbx-dedup-partial |
| db-append.auth | APPEND to db, one certificate | ovmf-dbx-dedup-partial -> ovmf-db-append |

SHA-256:

```
76538be2d1eb47aff6cfc016c844745b0c0e654de839371673bcb3c08b8cc617  db-append.auth
d504aa11868bab241cc20ce6e164abb8f3fbab9fd4a45d2f885848cd3b452729  dbx-append.auth
e5ffafef4c4fe3c9f3e2bfe9d9a1d3707803eb2c1adcd9703b879ba8a1c389a7  dbx-partial.auth
```
