# PCR 7 event logs of OVMF (lab VM)

Event logs of a lab VM booted by OVMF with Secure Boot on and a software TPM, one directory per boot, in boot order.
Each holds the log (`eventlog.bin`, the kernel's binary_bios_measurements), the SHA-256 PCR 7 the TPM reported in the
same boot (`pcr7.txt`) and the db/dbx data efivarfs held then (`db.bin`, `dbx.bin`). Only public data: certificates and
hashes of throwaway lab test keys. Used by `foil-tcglog-test.c`.

| boot | between the previous boot and this one |
|---|---|
| ovmf-base | - |
| ovmf-dbx-append | authenticated APPEND of one new dbx entry |
| ovmf-dbx-dedup-full | the same APPEND again |
| ovmf-dbx-dedup-partial | APPEND of one entry already in dbx and one new |
| ovmf-db-append | authenticated APPEND of one certificate to db |

SHA-256:

```
06ec17812f90600caec11792c49634bcef068a3a29325b56cf6c89916456cb2f  ovmf-base/db.bin
1157996ed0f45b260487ce976cbac9b6f7fd35cf69b884c8af3185aea101643d  ovmf-base/dbx.bin
ddb6785df387b784d994c5989cf19fbf1089ca589be85fd401aa95c2fe4b23fd  ovmf-base/eventlog.bin
f1543467500301c0083c0ced5a60535a2eeeeeb6acb9e20fe530c469fc9ce23c  ovmf-base/pcr7.txt
1e4aab84db7ef01931fd0a4ebc999348b313c87f37c1857634ef6fc7baf40c30  ovmf-db-append/db.bin
52a6c3a49254418c172077d4d1f8f1ab4b4ed78cbf4f4721fc6abaf3cf0b260d  ovmf-db-append/dbx.bin
99086c1ac7f0ee5ad859e96b4c24558bffedf37b2eb687f0ec1bc828796bbce5  ovmf-db-append/eventlog.bin
3230ae63ba78c70cccf59877b1e9998d714b00946c3dffe3b880abd976d21af5  ovmf-db-append/pcr7.txt
06ec17812f90600caec11792c49634bcef068a3a29325b56cf6c89916456cb2f  ovmf-dbx-append/db.bin
92a3ce35b9477d2266b55a4c472982a13123f0c57d7eba96ae706ce2b67fc341  ovmf-dbx-append/dbx.bin
b54e0b8adc878e6e557d57d6be4d0b4bee82c645c9139204dc98ae0676a65f04  ovmf-dbx-append/eventlog.bin
c5feba4f746bf379dd8d2fbd9b302184268a2a0f91d76b0574ade07ce1eda170  ovmf-dbx-append/pcr7.txt
06ec17812f90600caec11792c49634bcef068a3a29325b56cf6c89916456cb2f  ovmf-dbx-dedup-full/db.bin
92a3ce35b9477d2266b55a4c472982a13123f0c57d7eba96ae706ce2b67fc341  ovmf-dbx-dedup-full/dbx.bin
912dc2b7aa516b23a60137bf8e0454be7fdec5e34fe7954d2dfde12505683777  ovmf-dbx-dedup-full/eventlog.bin
c5feba4f746bf379dd8d2fbd9b302184268a2a0f91d76b0574ade07ce1eda170  ovmf-dbx-dedup-full/pcr7.txt
06ec17812f90600caec11792c49634bcef068a3a29325b56cf6c89916456cb2f  ovmf-dbx-dedup-partial/db.bin
52a6c3a49254418c172077d4d1f8f1ab4b4ed78cbf4f4721fc6abaf3cf0b260d  ovmf-dbx-dedup-partial/dbx.bin
b225ede0b19805f750413f6bad2ae55f5a7e388d9b69497c1eca1055e2b934b1  ovmf-dbx-dedup-partial/eventlog.bin
5a1bdb3ddb9c268044e91b415af56465e5bf96ee6edebe4c4a7568676581eb7e  ovmf-dbx-dedup-partial/pcr7.txt
```
