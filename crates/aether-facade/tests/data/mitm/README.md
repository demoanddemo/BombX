# MITM CA test data (M4.15 T3)

Throwaway test material for `tests/m415_mitm_ca.rs`. **Never trust these
certificates anywhere**: their private keys are committed on purpose.
Passphrase of every `.p12`: `bombx-test`.

| File | What |
|---|---|
| `ca_rsa_legacy.p12` | RSA 2048 CA, legacy PKCS#12 (RC2-40 / 3DES, SHA-1 MAC), the format Apple and older OpenSSL / Surge write |
| `ca_ec_aes.p12` | ECDSA P-256 CA, PBES2 (PBKDF2 + AES-256-CBC, SHA-256 MAC) |
| `leaf_not_ca.p12` | server certificate (`CA:FALSE`) signed by the EC CA; import must refuse it |
| `rsa_ca.der`, `ec_ca.der` | the two CA certificates (DER) |
| `rsa_key.pk8.der`, `ec_key.pk8.der` | their PKCS#8 private keys, used to check that no key bytes reach SQLite or the shared directory |

Made with OpenSSL 3.0 (`ca.cnf`: `basicConstraints=critical,CA:TRUE`,
`keyUsage=critical,keyCertSign,cRLSign`):

```sh
openssl req -x509 -newkey rsa:2048 -nodes -keyout rsa_key.pem -out rsa_ca.pem -days 7300 -config ca.cnf -extensions v3_ca
openssl pkcs12 -export -legacy -in rsa_ca.pem -inkey rsa_key.pem -passout pass:bombx-test -out ca_rsa_legacy.p12
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ec_key.pem -out ec_ca.pem -days 7300 -config ca.cnf -extensions v3_ca -subj "/O=Example Test Org/CN=Example EC Test CA"
openssl pkcs12 -export -in ec_ca.pem -inkey ec_key.pem -passout pass:bombx-test -out ca_ec_aes.p12
# leaf: CSR signed by the EC CA with CA:FALSE, serverAuth, then pkcs12 -export as above
```

The CAs expire in 2046; regenerate them before then.
