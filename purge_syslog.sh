#!/bin/bash
# Purge des logs de la base MySQL Syslog (RSYSLOG) - Version 3
# Supprime de la table SystemEvents les enregistrements reçus depuis plus de RETENTION jours.
# Emplacement : /root/Scripts/purge_syslog.sh (propriétaire root, droits 700)
# Exécuté par cron toutes les 24h et à chaque redémarrage de la machine.

# ---------- Paramètres d'exécution ----------
RETENTION=365                         # Durée de rétention des logs (en jours) - actuellement 12 mois
MYSQL_USER="coessi"                   # Identifiant MySQL (droits SELECT et DELETE sur Syslog.SystemEvents)
MYSQL_PASSWD='1234567890##@@!!'       # Mot de passe MySQL, entre apostrophes
MYSQL_DB="Syslog"                     # Base de données alimentée par RSYSLOG
BATCH_SIZE=10000                      # Nombre d'enregistrements supprimés par lot
LOG_DIR="/var/log"                    # Répertoire du fichier de log du script

# ---------- Initialisation ----------
umask 077
SCRIPT="${0##*/}"
SCRIPT="${SCRIPT%%.*}"
LOG_FILE="$LOG_DIR/$SCRIPT.log"
LOCK_FILE="/var/run/$SCRIPT.lock"
TMP_LOG=$(mktemp "/tmp/$SCRIPT.XXXXXX") || exit 1
MYSQL_CNF=""
CONDITION="ReceivedAt < NOW() - INTERVAL $RETENTION DAY"

# Écrit une ligne dans le log temporaire
log() {
	echo "$1" >> "$TMP_LOG"
}

# Exécute une requête SQL ; les erreurs MySQL sont ajoutées au log
sql_exec() {
	mysql --defaults-extra-file="$MYSQL_CNF" -B -s -N "$MYSQL_DB" -e "$1" 2>> "$TMP_LOG"
}

# Fonction sortie du script : supprime les fichiers temporaires et recopie le log
sortie() {
	log "+++$(date) Fin $SCRIPT (code retour $1)"
	[ -n "$MYSQL_CNF" ] && rm -f "$MYSQL_CNF"
	cat "$TMP_LOG" >> "$LOG_FILE" 2>/dev/null || cat "$TMP_LOG" >&2
	rm -f "$TMP_LOG"
	exit "$1"
}

trap 'log "(E) Script interrompu par un signal"; sortie 1' HUP INT TERM

log "+++$(date) Debut $SCRIPT"
log "(I) Purge des logs antérieures à $RETENTION jours"

# ---------- Contrôles préalables ----------
if [ "$(id -u)" -ne 0 ]; then
	log "(E) Le script doit être exécuté par root"
	sortie 1
fi

if ! [[ "$RETENTION" =~ ^[0-9]+$ ]] || [ "$RETENTION" -lt 1 ]; then
	log "(E) Paramètre RETENTION invalide : '$RETENTION' (nombre de jours attendu)"
	sortie 1
fi

if ! [[ "$BATCH_SIZE" =~ ^[0-9]+$ ]] || [ "$BATCH_SIZE" -lt 1 ]; then
	log "(E) Paramètre BATCH_SIZE invalide : '$BATCH_SIZE'"
	sortie 1
fi

if [ -z "$MYSQL_USER" ] || [ -z "$MYSQL_PASSWD" ]; then
	log "(E) Identifiant ou mot de passe MySQL non renseigné"
	sortie 1
fi

if ! command -v mysql > /dev/null 2>&1; then
	log "(E) Commande mysql introuvable"
	sortie 1
fi

# Une seule exécution à la fois (cron et redémarrage peuvent se chevaucher)
exec 9> "$LOCK_FILE"
if ! flock -n 9; then
	log "(W) Une autre exécution du script est déjà en cours, abandon"
	sortie 2
fi

# ---------- Fichier d'identifiants temporaire ----------
# Les identifiants ne sont pas passés en ligne de commande (visibles avec ps) :
# ils sont écrits dans un fichier temporaire lisible par root seul, supprimé en fin de script.
MYSQL_CNF=$(mktemp "/tmp/$SCRIPT.cnf.XXXXXX") || { log "(E) Impossible de créer le fichier d'identifiants temporaire"; sortie 1; }
user_esc=${MYSQL_USER//\\/\\\\};   user_esc=${user_esc//\"/\\\"}
passwd_esc=${MYSQL_PASSWD//\\/\\\\}; passwd_esc=${passwd_esc//\"/\\\"}
printf '[client]\nuser="%s"\npassword="%s"\n' "$user_esc" "$passwd_esc" > "$MYSQL_CNF"
unset user_esc passwd_esc

# ---------- Comptage des enregistrements à supprimer ----------
compteur=$(sql_exec "SELECT COUNT(*) FROM SystemEvents WHERE $CONDITION")
cr=$?
if [ $cr -ne 0 ] || ! [[ "$compteur" =~ ^[0-9]+$ ]]; then
	log "(E) Erreur lors du comptage des enregistrements. Code retour $cr"
	sortie 1
fi

if [ "$compteur" -eq 0 ]; then
	log "(I) Il n'y a pas d'enregistrements plus vieux que $RETENTION jours"
	sortie 0
fi
log "(I) Il y a $compteur enregistrements à supprimer"

# ---------- Suppression par lots ----------
total=0
while true; do
	supprimes=$(sql_exec "DELETE FROM SystemEvents WHERE $CONDITION LIMIT $BATCH_SIZE; SELECT ROW_COUNT();")
	cr=$?
	if [ $cr -ne 0 ] || ! [[ "$supprimes" =~ ^[0-9]+$ ]]; then
		log "(E) Erreur lors de la suppression des enregistrements. Code retour $cr"
		log "(E) $total enregistrements supprimés avant l'erreur"
		sortie 1
	fi
	total=$((total + supprimes))
	[ "$supprimes" -lt "$BATCH_SIZE" ] && break
done

log "(I) $total enregistrements supprimés. L'opération s'est déroulée correctement"
sortie 0
