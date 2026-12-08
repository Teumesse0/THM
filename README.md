# TryHackMe — Writeups

Writeups publics (versions publiables) de challenges TryHackMe / SideQuests.
Flags et solutions exactes caviardés ; seule la méthodologie est publiée.

| Challenge | Type | Résumé |
|-----------|------|--------|
| [WordTravelsFast](WordTravelsFast/) | SideQuest / forensics+reverse | MP4 → ELF caché (atom `free`, réécriture 64 octets d'en-tête) → Sokoban résolu par push-BFS |
| [CypherCreekClinic](CypherCreekClinic/) | AoC 2026 / DICOM-PACS + web | AE Title aléatoire trouvé par OSINT (crack mdp réutilisé → IDOR → OCR photo console) → C-STORE injection de commande (`InstitutionName`) → tar wildcard cron root |
