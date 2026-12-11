#!/usr/bin/env python3
# Décode le DepotToken embarqué dans version.dll (XOR par DEPOT_SESSION).
blob = bytes.fromhex("170b7a3d795c766d0f1c5e59306c0b0344196a042b011e")
key  = b"CC7F-4E2A-91D3"   # = env DEPOT_SESSION (Vol3 windows.envars)
print(bytes(b ^ key[i % len(key)] for i, b in enumerate(blob)).decode())
