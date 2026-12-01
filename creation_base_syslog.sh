#!/bin/bash
# Création de la base MySQL Syslog alimentée par RSYSLOG sur VMLOGS (Debian)
# - Démarre MariaDB et l'active au démarrage
# - Sécurise l'installation (utilisateurs anonymes, base test, root distant)
# - Crée la base, les tables SystemEvents / SystemEventsProperties et l'index ReceivedAt
# - Crée le compte rsyslog (INSERT) et le compte coessi (SELECT, DELETE)
# - Configure RSYSLOG pour écrire dans la base (file d'attente si la base est indisponible)
# - Fait démarrer RSYSLOG après MariaDB au démarrage de la machine
# - Vérifie la chaîne complète : logger -> RSYSLOG -> MySQL -> lecture/suppression par coessi
# Prérequis : paquets mariadb-server, rsyslog et rsyslog-mysql installés. À exécuter en root.
# Le script peut être relancé : il ne recrée pas ce qui existe et remet à jour les mots de passe.

# ---------- Paramètres ----------
MYSQL_DB="Syslog"                          # Nom de la base
RSYSLOG_USER="rsyslog"                     # Compte MySQL utilisé par RSYSLOG (écriture)
COESSI_USER="coessi"                       # Compte MySQL utilisé par purge_syslog.sh (lecture, suppression)
RSYSLOG_PASSWD='1234567890!!@@##'         # Mot de passe du compte rsyslog (vide = demandé à l'exécution)
COESSI_PASSWD='1234567890##@@!!'          # Mot de passe du compte coessi (vide = demandé à l'exécution)
PASSWD_MIN=12                              # Longueur minimale des mots de passe
SECURE_DB=1                                # 1 = sécurise MariaDB (équivalent mariadb-secure-installation)
REMOTE_RECEPTION=0                         # 1 = réception des logs réseau sur le port 514 (UDP et TCP)
RSYSLOG_CONF="/etc/rsyslog.d/mysql.conf"
RECEPTION_CONF="/etc/rsyslog.d/10-reception.conf"
SYSTEMD_DROPIN="/etc/systemd/system/rsyslog.service.d/after-mariadb.conf"
LOG_FILE="/var/log/creation_base_syslog.log"

# ---------- Initialisation ----------
umask 077
set -o pipefail
SCRIPT="${0##*/}"
COESSI_CNF=""
BACKUPS=()

exec > >(tee -a "$LOG_FILE") 2>&1

log()  { echo "$(date '+%F %T') $1"; }
fin() {
	[ -n "$COESSI_CNF" ] && rm -f "$COESSI_CNF"
	log "+++ Fin $SCRIPT (code retour $1)"
	exit "$1"
}
die()  { log "(E) $1"; fin 1; }
trap 'log "(E) Script interrompu par un signal"; fin 1' HUP INT TERM

# Exécute du SQL lu sur l'entrée standard en tant que root MySQL (socket unix) :
# les mots de passe ne passent jamais en ligne de commande.
sql_root() { mysql -B -s -N; }

# Échappement pour une chaîne SQL entre apostrophes
sql_esc() { local s=${1//\\/\\\\}; s=${s//\'/\\\'}; printf '%s' "$s"; }
# Échappement pour une chaîne entre guillemets (fichiers rsyslog et options MySQL)
dq_esc()  { local s=${1//\\/\\\\}; s=${s//\"/\\\"}; printf '%s' "$s"; }

# Relance ou démarre un service, avec ou sans systemd
service_cmd() {
	if command -v systemctl > /dev/null 2>&1 && [ -d /run/systemd/system ]; then
		systemctl "$1" "$2"
	else
		service "$2" "$1"
	fi
}

# Demande un mot de passe (saisie masquée, deux fois)
ask_passwd() {
	local var=$1 label=$2 p1 p2
	while true; do
		read -r -s -p "Mot de passe MySQL du compte $label : " p1; echo
		read -r -s -p "Confirmation : " p2; echo
		[ "$p1" = "$p2" ] && break
		echo "Les deux saisies sont différentes, recommencer."
	done
	printf -v "$var" '%s' "$p1"
}

check_passwd() {
	local label=$1 p=$2
	[ -n "$p" ] || die "Mot de passe du compte $label vide"
	[ ${#p} -ge $PASSWD_MIN ] || die "Mot de passe du compte $label trop court (minimum $PASSWD_MIN caractères)"
}

log "+++ Debut $SCRIPT"

# ---------- 1. Contrôles préalables ----------
[ "$(id -u)" -eq 0 ] || die "Le script doit être exécuté par root"
for cmd in mysql mysqladmin rsyslogd logger; do
	command -v "$cmd" > /dev/null 2>&1 || die "Commande $cmd introuvable (paquets mariadb-server, rsyslog requis)"
done
find /usr/lib -name ommysql.so 2> /dev/null | grep -q . \
	|| die "Module ommysql absent : installer le paquet rsyslog-mysql"
log "(I) Outils présents"

# ---------- 2. Démarrage de MariaDB ----------
service_cmd enable mariadb > /dev/null 2>&1
service_cmd start mariadb > /dev/null 2>&1
for _ in $(seq 1 30); do
	mysqladmin ping > /dev/null 2>&1 && break
	sleep 1
done
mysqladmin ping > /dev/null 2>&1 || die "Le serveur MariaDB ne répond pas (systemctl status mariadb)"
echo "SELECT 1;" | sql_root > /dev/null || die "Connexion root à MariaDB impossible"
log "(I) Serveur MariaDB démarré et accessible"

# ---------- 3. Mots de passe ----------
[ -n "$RSYSLOG_PASSWD" ] || ask_passwd RSYSLOG_PASSWD "$RSYSLOG_USER"
check_passwd "$RSYSLOG_USER" "$RSYSLOG_PASSWD"
[ -n "$COESSI_PASSWD" ] || ask_passwd COESSI_PASSWD "$COESSI_USER"
check_passwd "$COESSI_USER" "$COESSI_PASSWD"
# L'apostrophe compliquerait la saisie du paramètre MYSQL_PASSWD de purge_syslog.sh
[[ "$COESSI_PASSWD" == *"'"* ]] && die "Le mot de passe du compte $COESSI_USER ne doit pas contenir d'apostrophe"
[ "$RSYSLOG_PASSWD" != "$COESSI_PASSWD" ] || die "Les deux comptes doivent avoir des mots de passe différents"

# ---------- 4. Sécurisation de MariaDB ----------
if [ "$SECURE_DB" = "1" ]; then
	distants=$(echo "SELECT CONCAT('''', User, '''@''', Host, '''') FROM mysql.user
		WHERE User = '' OR (User = 'root' AND Host NOT IN ('localhost', '127.0.0.1', '::1'));" | sql_root) \
		|| die "Lecture des comptes MySQL impossible"
	{
		for compte in $distants; do echo "DROP USER $compte;"; done
		echo "DROP DATABASE IF EXISTS test;"
		echo "DELETE FROM mysql.db WHERE Db = 'test' OR Db = 'test\\_%';"
		echo "FLUSH PRIVILEGES;"
	} | sql_root || die "Erreur lors de la sécurisation de MariaDB"
	log "(I) MariaDB sécurisé (comptes anonymes, root distant et base test supprimés)"
fi

# ---------- 5. Base, tables, index et comptes ----------
sql_root << EOF || die "Erreur lors de la création de la base, des tables ou des comptes"
CREATE DATABASE IF NOT EXISTS \`$MYSQL_DB\` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE \`$MYSQL_DB\`;

CREATE TABLE IF NOT EXISTS SystemEvents (
	ID                 INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
	CustomerID         BIGINT,
	ReceivedAt         DATETIME NULL,
	DeviceReportedTime DATETIME NULL,
	Facility           SMALLINT NULL,
	Priority           SMALLINT NULL,
	FromHost           VARCHAR(60) NULL,
	Message            TEXT,
	NTSeverity         INT NULL,
	Importance         INT NULL,
	EventSource        VARCHAR(60),
	EventUser          VARCHAR(60) NULL,
	EventCategory      INT NULL,
	EventID            INT NULL,
	EventBinaryData    TEXT NULL,
	MaxAvailable       INT NULL,
	CurrUsage          INT NULL,
	MinUsage           INT NULL,
	MaxUsage           INT NULL,
	InfoUnitID         INT NULL,
	SysLogTag          VARCHAR(60),
	EventLogType       VARCHAR(60),
	GenericFileName    VARCHAR(60),
	SystemID           INT NULL
);

CREATE TABLE IF NOT EXISTS SystemEventsProperties (
	ID            INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
	SystemEventID INT NULL,
	ParamName     VARCHAR(255) NULL,
	ParamValue    TEXT NULL
);

-- Index utilisé par la purge (ReceivedAt < NOW() - INTERVAL n DAY)
CREATE INDEX IF NOT EXISTS idx_receivedat ON SystemEvents (ReceivedAt);

-- Compte RSYSLOG : écriture uniquement
CREATE USER IF NOT EXISTS '$RSYSLOG_USER'@'localhost';
ALTER USER '$RSYSLOG_USER'@'localhost' IDENTIFIED BY '$(sql_esc "$RSYSLOG_PASSWD")';
GRANT INSERT ON \`$MYSQL_DB\`.SystemEvents TO '$RSYSLOG_USER'@'localhost';
GRANT INSERT ON \`$MYSQL_DB\`.SystemEventsProperties TO '$RSYSLOG_USER'@'localhost';

-- Compte de purge : lecture et suppression uniquement
CREATE USER IF NOT EXISTS '$COESSI_USER'@'localhost';
ALTER USER '$COESSI_USER'@'localhost' IDENTIFIED BY '$(sql_esc "$COESSI_PASSWD")';
GRANT SELECT, DELETE ON \`$MYSQL_DB\`.SystemEvents TO '$COESSI_USER'@'localhost';

FLUSH PRIVILEGES;
EOF
log "(I) Base $MYSQL_DB, tables, index idx_receivedat et comptes $RSYSLOG_USER / $COESSI_USER prêts"

# ---------- 6. Configuration de RSYSLOG ----------
sauvegarde() {
	if [ -f "$1" ]; then
		cp -p "$1" "$1.bak.$(date +%Y%m%d%H%M%S)"
		BACKUPS+=("$1")
		log "(I) Ancien fichier $1 sauvegardé"
	fi
}

sauvegarde "$RSYSLOG_CONF"
cat > "$RSYSLOG_CONF" << EOF
# Écriture des logs dans la base MySQL $MYSQL_DB - généré par $SCRIPT
module(load="ommysql")
# Si la base est indisponible, les logs sont gardés en file d'attente puis écrits à son retour
*.* action(type="ommysql" server="localhost" db="$MYSQL_DB"
           uid="$(dq_esc "$RSYSLOG_USER")" pwd="$(dq_esc "$RSYSLOG_PASSWD")"
           action.resumeRetryCount="-1"
           queue.type="LinkedList"
           queue.filename="mysql_queue"
           queue.saveOnShutdown="on")
EOF
chmod 600 "$RSYSLOG_CONF"
log "(I) Fichier $RSYSLOG_CONF écrit (droits 600)"

if [ "$REMOTE_RECEPTION" = "1" ]; then
	if grep -Eqs '^[[:space:]]*(module\(load="imudp"|\$ModLoad[[:space:]]+imudp)' \
		/etc/rsyslog.conf /etc/rsyslog.d/*.conf; then
		log "(I) Réception réseau déjà configurée, fichier $RECEPTION_CONF non créé"
	else
		cat > "$RECEPTION_CONF" << EOF
# Réception des logs des machines du SI PASSI - généré par $SCRIPT
module(load="imudp")
input(type="imudp" port="514")
module(load="imtcp")
input(type="imtcp" port="514")
EOF
		chmod 644 "$RECEPTION_CONF"
		log "(I) Fichier $RECEPTION_CONF écrit (UDP et TCP 514)"
	fi
elif [ -f "$RECEPTION_CONF" ] && grep -q "généré par" "$RECEPTION_CONF"; then
	rm -f "$RECEPTION_CONF"
	log "(I) Réception réseau désactivée, fichier $RECEPTION_CONF supprimé"
fi

# Ordre de démarrage : RSYSLOG après MariaDB, pour ne pas perdre les logs du démarrage
mkdir -p "${SYSTEMD_DROPIN%/*}"
cat > "$SYSTEMD_DROPIN" << EOF
# Généré par $SCRIPT : RSYSLOG démarre après MariaDB
[Unit]
After=mariadb.service
Wants=mariadb.service
EOF
chmod 644 "$SYSTEMD_DROPIN"
if command -v systemctl > /dev/null 2>&1 && [ -d /run/systemd/system ]; then
	systemctl daemon-reload
fi
log "(I) Fichier $SYSTEMD_DROPIN écrit (RSYSLOG démarre après MariaDB)"

if ! rsyslogd -N1 > /tmp/rsyslog_check.$$ 2>&1; then
	cat /tmp/rsyslog_check.$$; rm -f /tmp/rsyslog_check.$$
	die "Configuration RSYSLOG invalide (voir ci-dessus). Les sauvegardes .bak sont conservées"
fi
rm -f /tmp/rsyslog_check.$$
service_cmd enable rsyslog > /dev/null 2>&1
service_cmd restart rsyslog > /dev/null 2>&1 || die "Redémarrage de RSYSLOG impossible (systemctl status rsyslog)"
log "(I) Configuration RSYSLOG valide, service redémarré"

# ---------- 7. Vérification de bout en bout ----------
COESSI_CNF=$(mktemp "/tmp/$SCRIPT.cnf.XXXXXX") || die "Création du fichier d'identifiants temporaire impossible"
printf '[client]\nuser="%s"\npassword="%s"\n' "$(dq_esc "$COESSI_USER")" "$(dq_esc "$COESSI_PASSWD")" > "$COESSI_CNF"
sql_coessi() { mysql --defaults-extra-file="$COESSI_CNF" -B -s -N "$MYSQL_DB" -e "$1"; }

marqueur="TEST_CREATION_BASE_$$_$(date +%s)"
sleep 2
logger -t "$SCRIPT" "$marqueur"
trouve=0
for _ in $(seq 1 15); do
	trouve=$(sql_coessi "SELECT COUNT(*) FROM SystemEvents WHERE Message LIKE '%$marqueur%'") \
		|| die "Connexion du compte $COESSI_USER impossible"
	[ "$trouve" -gt 0 ] && break
	sleep 1
done
if [ "$trouve" -gt 0 ]; then
	log "(I) Message de test enregistré par RSYSLOG et lu par $COESSI_USER"
	supprimes=$(sql_coessi "DELETE FROM SystemEvents WHERE Message LIKE '%$marqueur%'; SELECT ROW_COUNT();") \
		|| die "Le compte $COESSI_USER ne peut pas supprimer d'enregistrements"
	log "(I) Message de test supprimé par $COESSI_USER ($supprimes enregistrement)"
else
	die "Le message de test n'est pas arrivé dans la base : voir journalctl -u rsyslog -n 50"
fi

log "(I) Installation terminée. Renseigner MYSQL_PASSWD (mot de passe de $COESSI_USER) dans /root/Scripts/purge_syslog.sh"
fin 0
