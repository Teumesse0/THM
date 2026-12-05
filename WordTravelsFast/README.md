# Word Travels Fast — SideQuest (Bandit Yeti)

**Flag : `[REDACTED]`**

Format attendu `[A-Za-z]{3}-[A-Za-z]{5}` ✔

---

## 1. Triage
`challenge.mp4` : MP4 ISO standard, 46 s, 1920×1080, 2 pistes (H.264 + AAC). Rien dans exiftool/ffprobe/mediainfo/strings. Mais la carte des atomes montre un atom **`free` de 7479 octets en toute fin** de fichier.

```bash
python3 - <<'PY'   # lister les atomes
import struct;d=open('challenge.mp4','rb').read()
# ... parcours ftyp/moov/mdat/free -> free final @ offset 9845895
PY
```

## 2. Le poème caché + un en-tête ELF
Le payload du `free` final commence par un poème du Yeti puis **l'en-tête ELF64 encodé en hexadécimal ASCII** (128 caractères hex = 64 octets) :

> *A video I leave for the fools who ascend, / but films become fangs when the first bytes you bend. / **Strike the head from the reel, sixty-four runes overwrite**, / and the elf beneath wakes to greet you tonight.*
>
> `7f454c4602010100...0100000000000000`

Traduction : **remplacer les 64 premiers octets du MP4 par cet en-tête** → le fichier entier devient un exécutable ELF.

```bash
python3 - <<'PY'
import binascii
d=bytearray(open('challenge.mp4','rb').read())
tail=bytes(d[9845903:9845903+7479])
import re
hx=''.join(re.findall(r'[0-9a-fA-F]{32,}', tail.decode('latin1')))
d[0:64]=binascii.unhexlify(hx)          # écrase les 64 "runes"
open('revealed.elf','wb').write(d)
PY
chmod +x revealed.elf
file revealed.elf   # ELF 64-bit LSB executable, x86-64, statically linked
```

## 3. Reverse de l'ELF
ELF statique écrit à la main : 1 segment `PT_LOAD` @`0x400000` R+X, entry `0xd63e16`.
Une routine @`0xd63e6d` déchiffre une grille 76×28 :

```
octet = table[0x965176 + 76*j + i] XOR ((11*i + 29*j + 55) & 0xff)
```

La grille décodée est un **Sokoban**. Les textes à l'écran et la bannière sont aussi encodés (bannière bloc @`0x965096` = « RANSOMMIT » ; textes via keystream `cl=0x5a, +=0x6d` ou XOR constant `0x5a`).

## 4. Émulation (l'exécution directe d'un binaire non fiable est refusée)
Émulation CPU en bac à sable avec **Unicorn**, syscalls interceptés (aucun syscall réel sur l'hôte) : `write`=capture, `read`=0, `ioctl`/`nanosleep`=0. La sortie terminal est rejouée dans **pyte**.

L'écran révèle les règles :
> *To get the flag, push crates **A B C D** onto letter tiles. Their final positions must ascend from left to right.*

- Tuiles (ligne 6) : `B C D` (col 34-36) · `F G H I J` (col 38-42) ; le mur col 37 = le **tiret**.
- Caisses (ligne 8) : `b c d a` → affichées `B C D A` aux col 34/36/38/41. Joueur `@` en (10,37).

## 5. Résolution
Tuiles `C`(col35) et `J`(col42) ne sont pas atteignables par poussée verticale (mur ligne 7 dessous), mais le corridor ligne 9 permet de repositionner les caisses.

**Push-BFS exhaustif** (538 032 états, état = positions des caisses + région joueur normalisée) → 24 packings terminaux possibles (4 caisses sur tuiles), dont **un seul est croissant gauche→droite**.

Parmi ces 24 packings, **un seul respecte la contrainte « croissant gauche→droite »** : il fixe donc le flag de manière unique. On lit alors les 8 tuiles de la ligne 6 (4 écrasées par les caisses A/B/C/D, 4 conservant leur lettre d'origine), le mur central servant de tiret.

Le flag exact est **caviardé** ici (`[REDACTED]`) ; il a été confirmé par rejeu de la solution dans l'émulateur. Version complète : local + NAS uniquement.

## Chaîne reproductible
```bash
# 1. extraire l'ELF
python3 build_elf.py            # écrase les 64 premiers octets (cf. §2)
# 2. résoudre + vérifier
python3 solve_sokoban.py        # push-BFS -> unique packing croissant (flag redacted)
# (rejeu émulé de la solution : non publié)
```

## FLAG
```
[REDACTED]   # version complète en local + NAS uniquement
```
