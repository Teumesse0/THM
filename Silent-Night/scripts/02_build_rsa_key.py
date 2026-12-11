#!/usr/bin/env python3
# Reconstruit la clé privée RSA PEM (PKCS#8) à partir de p, q, e.
from Crypto.PublicKey import RSA
p = int(input("p = ")); q = int(input("q = ")); e = 65537
n = p*q; d = pow(e, -1, (p-1)*(q-1))
key = RSA.construct((n, e, d, p, q))
open("server_pk8.pem","wb").write(RSA.import_key(key.export_key()).export_key(pkcs=8))
print("server_pk8.pem écrit — modulus:", hex(n))
