# THM — Silent Night (Forensics, Hard)

> **Flag :** `THM{Th3_N1ght_H@s_G0n3_S1l3nt_Th1s_TiMe_Ar0unD}`

Deux preuves fournies sur le bureau de l'hôte d'analyse (`C:\Users\Administrator\Desktop\artifacts\`) :
`memory.mem` (RAM de CLARA-LAPTOP, ~5,3 Go) et `capture.pcapng` (~17 Mo).
Le poste de `clara.frost` a exécuté un « depot utility » qui a contacté un serveur inconnu dans la nuit.
Il faut **combiner** ce que l'utilitaire cachait (clé + routine) et ce que le serveur a servi (blob chiffré).

---

## 0. Récupération des preuves (seul RDP ouvert)

```bash
nmap -Pn -p 22,445,3389,5985 10.129.177.157     # -> seul 3389/RDP ouvert (445/5985/22 filtrés)
```

SMB/WinRM filtrés ⇒ exfil par **redirection de lecteur RDP** + copie PowerShell en session.
FreeRDP a besoin d'un display ⇒ on le lance sous **Xvfb** et on pilote le bureau avec `xdotool`
(saisie fiable via le **presse-papier** `xclip`, l'« alternate shell » `/shell:` étant ignoré par le serveur).

```bash
Xvfb :99 -screen 0 1280x800x24 &
DISPLAY=:99 xfreerdp3 /v:10.129.177.157 /u:Administrator /p:'***' /cert:ignore \
  /drive:kali,/root/thm/silent-night/evidence /dynamic-resolution +clipboard &
# Run -> powershell ; puis coller + exécuter :
#   gci C:\Users\Administrator\Desktop\artifacts | % { Copy-Item $_.FullName \\tsclient\kali\ -Force }
```

| Fichier | Taille | SHA-256 |
|---|---|---|
| memory.mem | 5 560 598 528 | `16e1a26f259844079fe52d51e113f0c7713626a01bdc10510cce14234aa1605f` |
| capture.pcapng | 17 171 576 | `234326a399e0d45469bb36b098025ae8a0814fa9949366a824cdcc968046fc0b` |

Originaux jamais modifiés ; analyse hors-ligne sur Kali.

---

## 1. Mémoire — identifier l'utilitaire (Volatility 3)

```bash
vol -f memory.mem windows.info      # Win10 19041, SystemTime 2026-11-25 14:17:08 UTC, TZ Eastern (UTC-5)
vol -f memory.mem windows.pslist
vol -f memory.mem windows.netscan
```

Process anormal : **`DepotView.exe`** — PID **8844**, PPID 2720 (`explorer.exe`), start **14:15:19 UTC**,
avec un `conhost.exe` enfant. Chemin :

```
C:\Users\clara.frost\AppData\Local\CypherCreek\DepotView\DepotView.exe
```

`FTK Imager.exe` (PID 7580) apparaît aussi : c'est l'outil qui a pris la RAM.

```bash
vol -f memory.mem windows.cmdline --pid 8844
vol -f memory.mem windows.envars  --pid 8844      # -> DEPOT_SESSION=CC7F-4E2A-91D3   (clé !)
vol -f memory.mem windows.filescan | grep -i cyphercreek
vol -f memory.mem -o out windows.dumpfiles --virtaddr 0x...   # DepotView.exe + version.dll
```

Dans le répertoire de l'exe : un **`version.dll`** → **DLL sideloading** (DepotView lit un champ de
version-info `DepotToken` via `VerQueryValueW`, intercepté par le faux `version.dll`).

---

## 2. version.dll — la routine cachée

`version.dll` (24 Ko, natif x64) :
- **proxy** les vraies API (`GetFileVersionInfoSizeW/W`, `VerQueryValueW`) vers `system32\version.dll` ;
- lit **`DEPOT_SESSION`** (`GetEnvironmentVariableA`) et protège un buffer (`VirtualLock`) ;
- contient, juste après la chaîne `DEPOT_SESSION`, **23 octets XOR** :

```
170b7a3d 795c766d 0f1c5e59 306c0b03 44196a04 2b011e
XOR "CC7F-4E2A-91D3"  ->  THM{Th3_N1ght_H@s_G0n3_      <-- DepotToken = 1re moitié
```

```bash
python3 scripts/03_xor_depottoken.py      # THM{Th3_N1ght_H@s_G0n3_
```

> Piège : si on arrête la collecte au premier octet `0x00`, on tombe pile sur la fin du token
> (l'octet suivant est du padding nul). Ici c'est la vraie fin ; vérifier en décodant une fenêtre fixe.

---

## 3. PCAP — le serveur inconnu (TLS_RSA, clé 1024 bits factorable)

```bash
tshark -r capture.pcapng -Y 'tls.handshake.extensions_server_name' -T fields \
  -e ip.dst -e tls.handshake.extensions_server_name | sort -u
# -> 192.168.1.141  silent-night.thm    (seule cible privée / .thm, le reste = bruit MS/Google)
```

Flux (stream 84) : **TLSv1.2 `TLS_RSA_WITH_AES_128_GCM_SHA256`**, pas de ServerKeyExchange ⇒ **RSA statique**.
Le certificat auto-signé « Cypher Creek Supply Depot » n'a qu'une clé **RSA-1024**… aux **primes très proches** :

```bash
openssl x509 -inform DER -in cert.der -noout -modulus
python3 scripts/01_fermat_factor.py <modulus_hex>     # FACTORISÉ en 0 itération (Fermat)
python3 scripts/02_build_rsa_key.py                   # -> server_pk8.pem (modulus == cert)
```

> La RAM a été prise à **14:17 UTC**, la session TLS est à **19:22 UTC** (≈5 h plus tard, IP cliente
> différente) ⇒ les secrets Schannel de cette session **ne sont pas** en mémoire. Inutile de chasser
> les master-secrets/lsass : la **faiblesse de la clé serveur** est la voie prévue.

Déchiffrement avec la clé privée reconstruite (tshark 4.6 : `tls.keys_list` est **obsolète**, utiliser l'UAT `rsa_keys`) :

```bash
tshark -r capture.pcapng -o 'uat:rsa_keys:"server_pk8.pem",""' -q -z follow,tls,ascii,84
```

```http
GET /manifest/latest HTTP/1.1
Host: silent-night.thm
User-Agent: curl/7.83.1

HTTP/1.1 200 OK
Content-Type: application/json

{"depot":"Cypher Creek Supply Depot","manifest":"2.3","cipher":"rc4",
 "key":"depot token","encoding":"hex",
 "sealed":"dc1d91063867819b6ed4940a6eba2dede7b7a87c35058190"}
```

---

## 4. Assemblage

Le manifest dit : `cipher=rc4`, `key="depot token"` → la clé RC4 est le **DepotToken** (sortie de l'étape 2).

```bash
python3 scripts/04_rc4_unseal.py
# RC4(sealed, key="THM{Th3_N1ght_H@s_G0n3_") = S1l3nt_Th1s_TiMe_Ar0unD}
```

```
1re moitié (binaire)  : THM{Th3_N1ght_H@s_G0n3_
2e  moitié (serveur)  : S1l3nt_Th1s_TiMe_Ar0unD}
---------------------------------------------------
FLAG : THM{Th3_N1ght_H@s_G0n3_S1l3nt_Th1s_TiMe_Ar0unD}
```

---

## IOC

| Type | Valeur |
|---|---|
| Binaire | `…\clara.frost\AppData\Local\CypherCreek\DepotView\DepotView.exe` — sha256 `41b7388881eb6e5a37c17f7e0e18ae8398e26e34eaea342950b6e587c3ab0d37` |
| Sideload DLL | `…\DepotView\version.dll` — sha256 `57e6cacca8d7cc184f554bd084a0f9f3231e158ac1950d8e406f296fba6d2e82` |
| Process | PID 8844 / PPID 2720 (explorer.exe), start 2026-11-25 14:15:19 UTC |
| Clés | `DEPOT_SESSION=CC7F-4E2A-91D3` (XOR) · `DepotToken` (RC4) |
| C2 | `silent-night.thm` → 192.168.1.141:443, `GET /manifest/latest`, UA `curl/7.83.1`, 2026-11-25 19:22:23 UTC |
| Cert | O=Cypher Creek Supply Depot, RSA-1024 Fermat-faible, serial `6d:eb:df:04:ae:b9:02:cb:5c:67:ba:ba:b9:49:0b:df:25:30:63:1d` |

## Résumé de la chaîne
RDP-only → exfil `\tsclient` → Vol3 netscan/pslist → `DepotView.exe` + `version.dll` sideload →
XOR(DEPOT_SESSION) = DepotToken (moitié 1) → PCAP TLS_RSA, cert RSA-1024 **Fermat** → clé privée →
tshark déchiffre `/manifest/latest` → `sealed` RC4 avec DepotToken (moitié 2) → **flag**.
