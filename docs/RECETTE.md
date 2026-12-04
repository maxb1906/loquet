# Recette Loquet sur VM Windows

## Généralités
- [ ] `loquet suite info --json` : contrat 2, profil `bilan`, domaine `session`.
- [ ] `loquet suite run --profile bilan --out C:\t\o --data C:\t\d --lang nl` : `result.json` v2 NL, rien hors `C:\t`.
- [ ] Double-clic : interface FR ; passage NL puis EN. `loquet check --nope` → code 7.

## VM jointe à un domaine AD (labo)
- [ ] Poste sain : canal sécurisé OK, DC affiché, décalage < 1 s, tickets Kerberos > 0, pas de constat.
- [ ] Restaurer un instantané ancien du poste (mot de passe machine périmé) → `loquet.trust.broken` critique.
- [ ] Couper le réseau vers le DC → `loquet.dc.unreachable` ; vérifier la sortie nltest FR et EN.
- [ ] Avancer l'horloge de 6 min (synchro coupée) → `loquet.time.skew` problème ; source « Local CMOS Clock » → constat source.
- [ ] Mauvais mot de passe sur un lecteur mappé jusqu'au verrouillage, puis bilan en administrateur sur le poste et sur le DC → `loquet.lockout.source` avec le poste appelant ; 4625 avec « mauvais mot de passe ».
- [ ] Non administrateur → limite « journal Sécurité non lu ».
- [ ] Identifiant Windows enregistré (`cmdkey /add:FILESRV …`) + échecs → `loquet.creds.stale` ; vérifier que seul le nom de cible apparaît.
- [ ] Profil : renommer la clé ProfileList en `.bak` (doublon) → profil temporaire à l'ouverture de session, constats `profile.temp` et `profile.bak`.

## VM jointe à Entra ID (locataire de test)
- [ ] Poste sain : PRT oui, DeviceAuthStatus SUCCESS.
- [ ] Appareil désactivé dans Entra → `loquet.device.auth` ; session sans PRT → `loquet.prt.missing` (vérifier le libellé des clés dsregcmd sur Windows 10 et 11, et la clé `AzureAdPrt` dans un Windows en français : non traduite attendue).
- [ ] VM sans vTPM → `loquet.hello.notpm` ; erreurs HelloForBusiness/Operational comptées.
