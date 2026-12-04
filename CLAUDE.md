# CLAUDE.md — Loquet

Outil de diagnostic d'authentification et de session de la suite **Casse** (nom provisoire). Lecture seule stricte.

- Squelette `socle/app` (GUI wailsgui + CLI + `suite info/run`, contrat v2), module `github.com/maxb1906/loquet`, Go pur, `CGO_ENABLED=0`, GPL-3.0.
- Collecte : `internal/collect` (sorties de dsregcmd, nltest, w32tm, klist, cmdkey via `winutil.Runner` ; journaux ; ProfileList). Les analyseurs de sorties (`parse.go`) s'appuient sur les clés non traduites (dsregcmd) ou les nombres (nltest, w32tm, klist) : tester avec des échantillons FR et EN.
- `cmdkey /list` : on ne garde que les noms de cible ; aucun secret, aucun mot de passe n'est jamais lu.
- Textes FR/NL/EN : `i18n/tool.py` → `make locales`. Avant chaque commit : `make all`. Recette Windows : `docs/RECETTE.md`.
