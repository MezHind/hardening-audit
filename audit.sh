#!/usr/bin/env bash
# hardening-audit : audit de durcissement Ubuntu Server (LECTURE SEULE)
# Ne modifie aucun fichier du système. Vérifie et recommande uniquement.

set -u

VERSION="0.1"
HOST="$(hostname)"
DATE="$(date -Iseconds)"
REPORT_DIR="./reports"
REPORT_FILE="${REPORT_DIR}/audit_${HOST}_$(date +%Y%m%d_%H%M%S).json"

# Couleurs
RED=$'\e[31m'; GREEN=$'\e[32m'; YELLOW=$'\e[33m'; RESET=$'\e[0m'

# Compteurs
TOTAL_WEIGHT=0
SCORE_WEIGHT=0
PASSED=0
FAILED=0
CRITICAL_FAIL=0
RESULTS=()

# Poids selon la sévérité
weight_of() {
  case "$1" in
    high)   echo 3 ;;
    medium) echo 2 ;;
    low)    echo 1 ;;
    *)      echo 1 ;;
  esac
}

# Échappement minimal pour le JSON
json_escape() {
  local s=${1//\\/\\\\}
  s=${s//\"/\\\"}
  s=${s//$'\n'/ }
  printf '%s' "$s"
}

# record ID TITRE SEVERITE STATUT CIS ISO RECOMMANDATION
record() {
  local id="$1" title="$2" sev="$3" status="$4" cis="$5" iso="$6" reco="$7"
  local w; w=$(weight_of "$sev")
  TOTAL_WEIGHT=$((TOTAL_WEIGHT + w))

  if [[ "$status" == "PASS" ]]; then
    SCORE_WEIGHT=$((SCORE_WEIGHT + w))
    PASSED=$((PASSED + 1))
    printf "[%sPASS%s] %-4s %s\n" "$GREEN" "$RESET" "$id" "$title"
  else
    FAILED=$((FAILED + 1))
    [[ "$sev" == "high" ]] && CRITICAL_FAIL=$((CRITICAL_FAIL + 1))
    printf "[%sFAIL%s] %-4s %s (%s)\n" "$RED" "$RESET" "$id" "$title" "$sev"
    printf "       -> %s\n" "$reco"
  fi

  RESULTS+=("{\"id\":\"$(json_escape "$id")\",\"title\":\"$(json_escape "$title")\",\"severity\":\"$sev\",\"status\":\"$status\",\"cis\":\"$(json_escape "$cis")\",\"iso27001\":\"$(json_escape "$iso")\",\"recommendation\":\"$(json_escape "$reco")\"}")
}

# ===== CONTROLES (ajoutés à l'étape 4) =====

# ---------- Groupe A : SSH ----------
# sshd -T affiche la configuration réellement appliquée (nécessite sudo)
SSHD_CONF="$(sshd -T 2>/dev/null)"

sshd_value() {
  echo "$SSHD_CONF" | awk -v k="$1" '$1==k {print $2; exit}'
}

# C1 : login root par SSH désactivé
v="$(sshd_value permitrootlogin)"
if [[ "$v" == "no" ]]; then
  record "C1" "SSH : connexion root désactivée" medium PASS "CIS Ubuntu - SSH (PermitRootLogin)" "ISO 27001:2022 A.8.2" ""
else
  record "C1" "SSH : connexion root désactivée" medium FAIL "CIS Ubuntu - SSH (PermitRootLogin)" "ISO 27001:2022 A.8.2" "Mettre 'PermitRootLogin no' dans /etc/ssh/sshd_config (valeur actuelle : ${v:-inconnue})"
fi

# C2 : authentification SSH par mot de passe désactivée
v="$(sshd_value passwordauthentication)"
if [[ "$v" == "no" ]]; then
  record "C2" "SSH : authentification par mot de passe désactivée" high PASS "CIS Ubuntu - SSH (PasswordAuthentication)" "ISO 27001:2022 A.8.5" ""
else
  record "C2" "SSH : authentification par mot de passe désactivée" high FAIL "CIS Ubuntu - SSH (PasswordAuthentication)" "ISO 27001:2022 A.8.5" "Utiliser des clés SSH et mettre 'PasswordAuthentication no' (valeur actuelle : ${v:-inconnue})"
fi

# C3 : limite de tentatives d'authentification SSH
v="$(sshd_value maxauthtries)"
if [[ -n "$v" && "$v" -le 4 ]]; then
  record "C3" "SSH : MaxAuthTries <= 4" medium PASS "CIS Ubuntu - SSH (MaxAuthTries)" "ISO 27001:2022 A.8.5" ""
else
  record "C3" "SSH : MaxAuthTries <= 4" medium FAIL "CIS Ubuntu - SSH (MaxAuthTries)" "ISO 27001:2022 A.8.5" "Mettre 'MaxAuthTries 4' (valeur actuelle : ${v:-inconnue})"
fi


# ---------- Groupe B : réseau et comptes ----------

# C4 : pare-feu actif (ufw ou nftables avec règles)
fw_ok=0
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
  fw_ok=1
elif command -v nft >/dev/null 2>&1 && [[ "$(nft list ruleset 2>/dev/null | grep -c 'chain')" -gt 0 ]]; then
  fw_ok=1
fi
if [[ $fw_ok -eq 1 ]]; then
  record "C4" "Pare-feu actif" high PASS "CIS Ubuntu - Firewall" "ISO 27001:2022 A.8.20" ""
else
  record "C4" "Pare-feu actif" high FAIL "CIS Ubuntu - Firewall" "ISO 27001:2022 A.8.20" "Activer ufw (sudo ufw enable) avec politique par défaut 'deny incoming'"
fi

# C5 : services dangereux en écoute (telnet 23, ftp 21, rsh/rlogin 513/514)
bad="$(ss -tln 2>/dev/null | awk 'NR>1 {n=split($4,a,":"); print a[n]}' | grep -xE '21|23|512|513|514' | sort -u | tr '\n' ' ')"
if [[ -z "$bad" ]]; then
  record "C5" "Aucun service non sécurisé en écoute (telnet/ftp/rsh)" high PASS "CIS Ubuntu - Services" "ISO 27001:2022 A.8.9" ""
else
  record "C5" "Aucun service non sécurisé en écoute (telnet/ftp/rsh)" high FAIL "CIS Ubuntu - Services" "ISO 27001:2022 A.8.9" "Désactiver les services écoutant sur les ports : $bad"
fi

# C6 : aucun compte avec mot de passe vide
empty="$(awk -F: '($2==""){print $1}' /etc/shadow 2>/dev/null | tr '\n' ' ')"
if [[ -z "$empty" ]]; then
  record "C6" "Aucun compte sans mot de passe" high PASS "CIS Ubuntu - User accounts" "ISO 27001:2022 A.5.17" ""
else
  record "C6" "Aucun compte sans mot de passe" high FAIL "CIS Ubuntu - User accounts" "ISO 27001:2022 A.5.17" "Définir un mot de passe ou verrouiller : $empty"
fi

# C7 : un seul compte UID 0
uid0="$(awk -F: '($3==0){print $1}' /etc/passwd | tr '\n' ' ')"
if [[ "$(echo $uid0 | wc -w)" -eq 1 ]]; then
  record "C7" "Seul root a l'UID 0" high PASS "CIS Ubuntu - User accounts" "ISO 27001:2022 A.8.2" ""
else
  record "C7" "Seul root a l'UID 0" high FAIL "CIS Ubuntu - User accounts" "ISO 27001:2022 A.8.2" "Comptes UID 0 : $uid0"
fi

# ---------- Groupe C : fichiers, mots de passe, correctifs ----------

# C8 : permissions des fichiers sensibles
perm_bad=""
check_perm() {  # fichier, perm_max (octal), propriétaire attendu
  local f="$1" max="$2" own="$3"
  [[ -e "$f" ]] || return
  local p o
  p="$(stat -c %a "$f")"; o="$(stat -c %U "$f")"
  if (( 8#$p > 8#$max )) || [[ "$o" != "$own" ]]; then
    perm_bad+="$f($p,$o) "
  fi
}
check_perm /etc/passwd 644 root
check_perm /etc/group 644 root
check_perm /etc/ssh/sshd_config 644 root
# /etc/shadow : root:root 640 ou root:shadow 640 -> on vérifie seulement la perm
sp="$(stat -c %a /etc/shadow 2>/dev/null)"
[[ -n "$sp" ]] && (( 8#$sp > 8#640 )) && perm_bad+="/etc/shadow($sp) "
if [[ -z "$perm_bad" ]]; then
  record "C8" "Permissions des fichiers sensibles correctes" medium PASS "CIS Ubuntu - File permissions" "ISO 27001:2022 A.8.3" ""
else
  record "C8" "Permissions des fichiers sensibles correctes" medium FAIL "CIS Ubuntu - File permissions" "ISO 27001:2022 A.8.3" "Corriger les permissions : $perm_bad"
fi

# C9 : expiration des mots de passe (PASS_MAX_DAYS <= 365) et longueur minimale
maxd="$(awk '$1=="PASS_MAX_DAYS"{print $2}' /etc/login.defs)"
if [[ -n "$maxd" && "$maxd" -le 365 ]]; then
  record "C9" "Expiration des mots de passe définie (<= 365 j)" medium PASS "CIS Ubuntu - Password policy" "ISO 27001:2022 A.5.17" ""
else
  record "C9" "Expiration des mots de passe définie (<= 365 j)" medium FAIL "CIS Ubuntu - Password policy" "ISO 27001:2022 A.5.17" "Mettre PASS_MAX_DAYS 365 (ou moins) dans /etc/login.defs (actuel : ${maxd:-inconnu})"
fi

# C10 : mises à jour de sécurité en attente
pending="$(apt-get -s upgrade 2>/dev/null | grep -c '^Inst.*-security')"
if [[ "$pending" -eq 0 ]]; then
  record "C10" "Aucune mise à jour de sécurité en attente" high PASS "CIS Ubuntu - Software updates" "ISO 27001:2022 A.8.8" ""
else
  record "C10" "Aucune mise à jour de sécurité en attente" high FAIL "CIS Ubuntu - Software updates" "ISO 27001:2022 A.8.8" "$pending mise(s) à jour de sécurité en attente : sudo apt update && sudo apt upgrade"
fi

# ---------- Groupe D : détection, intégrité, privilèges, noyau ----------

# C11 : journalisation d'audit (auditd actif)
if systemctl is-active --quiet auditd 2>/dev/null; then
  record "C11" "Journalisation d'audit active (auditd)" medium PASS "CIS Ubuntu - Logging and Auditing" "ISO 27001:2022 A.8.15" ""
else
  record "C11" "Journalisation d'audit active (auditd)" medium FAIL "CIS Ubuntu - Logging and Auditing" "ISO 27001:2022 A.8.15" "Installer et activer auditd : sudo apt install auditd && sudo systemctl enable --now auditd"
fi

# C12 : contrôle d'intégrité des fichiers (AIDE installé)
if dpkg -s aide >/dev/null 2>&1; then
  record "C12" "Contrôle d'intégrité des fichiers (AIDE installé)" medium PASS "CIS Ubuntu - Filesystem Integrity" "ISO 27001:2022 A.8.9" ""
else
  record "C12" "Contrôle d'intégrité des fichiers (AIDE installé)" medium FAIL "CIS Ubuntu - Filesystem Integrity" "ISO 27001:2022 A.8.9" "Installer AIDE : sudo apt install aide && sudo aideinit"
fi

# C13 : aucune règle sudo NOPASSWD
nopw="$(grep -rEs '^[^#]*NOPASSWD' /etc/sudoers /etc/sudoers.d/ 2>/dev/null | tr '\n' ' ')"
if [[ -z "$nopw" ]]; then
  record "C13" "Aucune règle sudo NOPASSWD" high PASS "CIS Ubuntu - Privilege escalation (sudo)" "ISO 27001:2022 A.8.2" ""
else
  record "C13" "Aucune règle sudo NOPASSWD" high FAIL "CIS Ubuntu - Privilege escalation (sudo)" "ISO 27001:2022 A.8.2" "Supprimer NOPASSWD des règles sudo (moindre privilège) : $nopw"
fi

# C14 : paramètres noyau réseau et mémoire
kern_bad=""
chk_sysctl() {  # clé, valeur attendue
  local v; v="$(sysctl -n "$1" 2>/dev/null)"
  [[ "$v" == "$2" ]] || kern_bad+="$1=${v:-?}(attendu $2) "
}
chk_sysctl net.ipv4.ip_forward 0
chk_sysctl net.ipv4.tcp_syncookies 1
chk_sysctl net.ipv4.conf.all.accept_redirects 0
chk_sysctl net.ipv4.conf.all.send_redirects 0
chk_sysctl kernel.randomize_va_space 2
if [[ -z "$kern_bad" ]]; then
  record "C14" "Paramètres noyau durcis (réseau, ASLR)" medium PASS "CIS Ubuntu - Network/Kernel parameters" "ISO 27001:2022 A.8.9" ""
else
  record "C14" "Paramètres noyau durcis (réseau, ASLR)" medium FAIL "CIS Ubuntu - Network/Kernel parameters" "ISO 27001:2022 A.8.9" "Corriger via /etc/sysctl.d/ : $kern_bad"
fi

# ===== RAPPORT =====

TOTAL=$((PASSED + FAILED))
if [[ $TOTAL_WEIGHT -gt 0 ]]; then
  SCORE_PCT=$(( SCORE_WEIGHT * 100 / TOTAL_WEIGHT ))
else
  SCORE_PCT=0
fi

mkdir -p "$REPORT_DIR"
{
  printf '{\n'
  printf '  "tool": "hardening-audit",\n'
  printf '  "version": "%s",\n' "$VERSION"
  printf '  "host": "%s",\n' "$(json_escape "$HOST")"
  printf '  "date": "%s",\n' "$DATE"
  printf '  "summary": {"total": %d, "passed": %d, "failed": %d, "critical_failed": %d, "weighted_score_percent": %d},\n' \
    "$TOTAL" "$PASSED" "$FAILED" "$CRITICAL_FAIL" "$SCORE_PCT"
  printf '  "results": [\n'
  last=$(( ${#RESULTS[@]} - 1 ))
  for i in "${!RESULTS[@]}"; do
    if [[ $i -lt $last ]]; then printf '    %s,\n' "${RESULTS[$i]}"; else printf '    %s\n' "${RESULTS[$i]}"; fi
  done
  printf '  ]\n}\n'
} > "$REPORT_FILE"

echo
echo "=============================================="
echo " Audit de $HOST - $DATE"
echo " Contrôles réussis : $PASSED / $TOTAL"
echo " Score pondéré     : ${SCORE_PCT}%"
echo " Échecs critiques  : $CRITICAL_FAIL"
echo " Rapport JSON      : $REPORT_FILE"
echo "=============================================="

# Code de sortie : 1 si au moins un contrôle de sévérité haute échoue
if [[ $CRITICAL_FAIL -gt 0 ]]; then
  exit 1
fi
exit 0
