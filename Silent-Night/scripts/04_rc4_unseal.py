#!/usr/bin/env python3
# RC4-déchiffre le blob "sealed" du manifest, clé = DepotToken.
def rc4(key, data):
    S = list(range(256)); j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) & 255; S[i], S[j] = S[j], S[i]
    out = bytearray(); i = j = 0
    for b in data:
        i = (i+1) & 255; j = (j + S[i]) & 255; S[i], S[j] = S[j], S[i]
        out.append(b ^ S[(S[i] + S[j]) & 255])
    return bytes(out)

sealed = bytes.fromhex("dc1d91063867819b6ed4940a6eba2dede7b7a87c35058190")
key    = b"THM{Th3_N1ght_H@s_G0n3_"      # DepotToken (sortie de 03_)
print("THM{Th3_N1ght_H@s_G0n3_" + rc4(key, sealed).decode())
