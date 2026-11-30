# hardening-audit

Script Bash d'audit de durcissement pour Ubuntu Server. **Lecture seule** : il vérifie la configuration et recommande des corrections, il ne modifie rien sur le système.

## Fonctionnalités
- 14 contrôles (SSH, pare-feu, comptes, permissions, mots de passe, correctifs, auditd, AIDE, sudo, paramètres noyau)
- Sévérité par contrôle (haute / moyenne / basse) et score pondéré
- Références CIS (famille de contrôle) et ISO/IEC 27001:2022 (Annexe A) par contrôle
- Rapport JSON horodaté dans `reports/`
- Code de sortie `1` si un contrôle de sévérité haute échoue (utilisable en automatisation), `0` sinon

## Utilisation
```bash
chmod +x audit.sh
sudo ./audit.sh
```
`sudo` est nécessaire pour lire `/etc/shadow` et exécuter `sshd -T`.

## Résultats sur une VM Ubuntu Server 26.04 LTS
| État | Contrôles réussis | Score pondéré | Échecs critiques |
|---|---|---|---|
| Avant durcissement | 7 / 14 | 57 % | 1 |
| Après durcissement | 13 / 14 | 94 % | 0 |

![Avant durcissement](screenshots/04_avant.png)
![Après durcissement](screenshots/05_apres.png)

Le contrôle C14 reste en échec volontairement : `net.ipv4.ip_forward=1` est requis par Docker sur cette machine (exception justifiée, documentée).

## Limites
- C9 lit `/etc/login.defs` : ne concerne que les **nouveaux** comptes (utiliser `chage -l` pour les comptes existants).
- C12 vérifie que AIDE est installé, pas que sa base est initialisée.
- Les références CIS indiquent la famille de contrôle, pas le numéro exact de recommandation.
- Testé uniquement sur Ubuntu Server 26.04 LTS.

## Évolutions prévues
Synchronisation NTP, `unattended-upgrades`, vérification des SUID, `faillock`, sortie compatible Wazuh.
