# TryHackMe — Writeups

Writeups publics (versions publiables) de challenges TryHackMe / SideQuests.
Flags et solutions exactes caviardés ; seule la méthodologie est publiée.

| Challenge | Type | Résumé |
|-----------|------|--------|
| [WordTravelsFast](WordTravelsFast/) | SideQuest / forensics+reverse | MP4 → ELF caché (atom `free`, réécriture 64 octets d'en-tête) → Sokoban résolu par push-BFS |
| [CypherCreekClinic](CypherCreekClinic/) | AoC 2026 / DICOM-PACS + web | AE Title aléatoire trouvé par OSINT (crack mdp réutilisé → IDOR → OCR photo console) → C-STORE injection de commande (`InstitutionName`) → tar wildcard cron root |
| [Hand-Me-Down](Hand-Me-Down/) | VM / Windows reverse engineering + privesc | User flag dans un crash dump WER (config ACL-denied). Root : switch debug = existence d'un fichier (dossier `logs` `Users:(WD)`) → le service SYSTEM relance le tray `/debug` tenant un handle Full-control vers son svchost → `DuplicateHandle` + parent-process spoofing + `CREATE_BREAKAWAY_FROM_JOB` → SYSTEM |
- [Silent Night](Silent-Night/) — Forensics Hard : DLL sideload (version.dll) + XOR(DEPOT_SESSION), TLS_RSA à clé 1024 bits Fermat-factorable → manifest RC4
