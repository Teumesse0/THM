#!/usr/bin/env python3
# Factorise un modulus RSA dont les deux premiers sont proches (Fermat).
# Usage: python3 01_fermat_factor.py <modulus_hex>
import sys, math
n = int(sys.argv[1], 16)
a = math.isqrt(n); a += 0 if a*a == n else 1
for i in range(1_000_000):
    b2 = a*a - n; b = math.isqrt(b2)
    if b*b == b2:
        p, q = a-b, a+b
        print("iters:", i); print("p =", p); print("q =", q); break
    a += 1
else:
    print("primes pas assez proches")
