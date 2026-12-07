# Test keys

Throwaway RSA and EC keys made with `openssl genpkey` only for these tests. They belong to no
account and open nothing. `*.pub.der` is the PKCS#1 `RSAPublicKey` of the matching key, which the
tests give to `ring` (an implementation independent of the type's) to verify the JWTs the
component signs.

- `rsa2048/3072/4096.pkcs8.pem`: accepted sizes. `rsa1024`: too small. `rsa4112`: too large.
- `rsa2048.pkcs1.pem` (`BEGIN RSA PRIVATE KEY`), `rsa2048.encrypted.pem` (password `lid-test`),
  `ec256.pkcs8.pem`: forms the type refuses.
