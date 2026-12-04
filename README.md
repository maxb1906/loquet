# Loquet

*Suite Casse — nom provisoire.* Diagnostic « je n'arrive pas à me connecter » : appartenance au domaine et à Entra ID (dsregcmd), canal sécurisé et contrôleur de domaine (nltest), décalage d'horloge avec le DC (Kerberos), événements Netlogon, verrouillages de compte (4740) et échecs de connexion (4625) avec leur origine, profils temporaires ou en double (`.bak`), Windows Hello (TPM, service biométrique, erreurs), identifiants Windows enregistrés susceptibles de porter un ancien mot de passe (noms seulement).

```
loquet                    interface graphique
loquet check [--days 7]   bilan (administrateur recommandé : journal Sécurité)
loquet suite info --json  contrat suite v2 (profil bilan, domaine session)
```

Lecture seule. Licence GPL-3.0. *EN: sign-in and session diagnostics (domain/Entra join, secure channel, clock skew, lockouts, temporary profiles, Windows Hello). NL: diagnose van aanmelding en sessie.*
