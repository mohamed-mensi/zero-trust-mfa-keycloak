#!/usr/bin/env python3
"""Numbers used in A.4, A.6, A.7 and A.8 (reproducible)."""
import math

digits, period = 6, 30
print(f"6-digit code: log2(10^6) = {math.log2(10**digits):.2f} bits")

for w in (0, 1, 3):
    n = 2 * w + 1                      # codes accepted at once
    p = n / 10**digits                 # one random guess
    print(f"W={w}: {n} accepted codes, p = {p:.1e} = 2^{math.log2(p):.2f}, "
          f"validity of an observed code <= {n*period} s")

p1 = 3 / 10**digits
print(f"W=1, 5 attempts: {5*p1:.1e}")

print(f"key length: 20 bytes = 160 bits")
print(f"entropy if 20 chars uniform over [A-Za-z0-9]: 20*log2(62) = {20*math.log2(62):.1f} bits")
