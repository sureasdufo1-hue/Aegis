#!/usr/bin/env bash
# ==============================================================================
# Aegis SOC — Safe CIS Ubuntu 24.04 LTS Hardening for Highpass Production VM
# Preserves:
#   - Docker Engine (keeps net.ipv4.ip_forward=1 and overlayfs)
#   - Admin SSH on Port 22222 (AllowUsers hpadmin, Pubkey only)
#   - Encrypted Wazuh SSH Reverse Tunnel (AllowTcpForwarding yes)
#   - Highpass Caddy JSON log readability (/opt/highpass/logs/edge_access.json)
# ==============================================================================
set -euo pipefail

export DEBIAN_FRONTEND=noninteractive

echo "[1/9] Installing security packages (auditd, libpam-pwquality, apparmor-utils, aide)..."
sudo apt-get update -qq
sudo apt-get install -y -qq auditd audispd-plugins libpam-pwquality apparmor apparmor-utils aide
sudo apt-get purge -y -qq telnet ftp rsync >/dev/null 2>&1 || true

echo "[2/9] Blacklisting unused kernel modules (preserving overlay for Docker)..."
cat <<'EOF' | sudo tee /etc/modprobe.d/90-cis-hardening.conf >/dev/null
install cramfs /bin/false
blacklist cramfs
install freevxfs /bin/false
blacklist freevxfs
install hfs /bin/false
blacklist hfs
install hfsplus /bin/false
blacklist hfsplus
install jffs2 /bin/false
blacklist jffs2
install udf /bin/false
blacklist udf
install dccp /bin/false
blacklist dccp
install tipc /bin/false
blacklist tipc
install rds /bin/false
blacklist rds
install sctp /bin/false
blacklist sctp
EOF

echo "[3/9] Applying CIS sysctl network & core dump hardening (keeping ip_forward=1 for Docker)..."
cat <<'EOF' | sudo tee /etc/sysctl.d/90-cis-hardening.conf >/dev/null
fs.suid_dumpable = 0
kernel.randomize_va_space = 2
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.tcp_syncookies = 1
net.ipv6.conf.all.accept_ra = 0
net.ipv6.conf.default.accept_ra = 0
EOF
sudo sysctl --system >/dev/null 2>&1 || true

cat <<'EOF' | sudo tee /etc/security/limits.d/90-cis-coredump.conf >/dev/null
* hard core 0
EOF

if [[ -f /etc/default/apport ]]; then
  sudo sed -i 's/^enabled=1/enabled=0/' /etc/default/apport
  sudo systemctl disable --now apport.service >/dev/null 2>&1 || true
fi

# Remount /dev/shm with noexec,nosuid,nodev
sudo mount -o remount,noexec,nosuid,nodev /dev/shm 2>/dev/null || true

echo "[4/9] Configuring login warning banners & time sync..."
BANNER_TEXT="Authorized uses only. All activity may be monitored and reported (Aegis SOC)."
echo "$BANNER_TEXT" | sudo tee /etc/issue >/dev/null
echo "$BANNER_TEXT" | sudo tee /etc/issue.net >/dev/null
sudo chmod 644 /etc/issue /etc/issue.net
sudo systemctl enable --now systemd-timesyncd >/dev/null 2>&1 || true

echo "[5/9] Hardening cron & at permissions..."
sudo chown root:root /etc/crontab
sudo chmod 600 /etc/crontab
for d in /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/cron.d; do
  if [[ -d "$d" ]]; then
    sudo chown root:root "$d"
    sudo chmod 700 "$d"
  fi
done
sudo rm -f /etc/cron.deny /etc/at.deny
sudo touch /etc/cron.allow /etc/at.allow
sudo chown root:root /etc/cron.allow /etc/at.allow
sudo chmod 640 /etc/cron.allow /etc/at.allow

echo "[6/9] Hardening SSH daemon (validated with sshd -t before reload)..."
cat <<'EOF' | sudo tee /etc/ssh/sshd_config.d/90-cis-hardening.conf >/dev/null
AllowUsers hpadmin
Banner /etc/issue.net
PermitRootLogin no
PasswordAuthentication no
PermitEmptyPasswords no
LoginGraceTime 60
MaxAuthTries 4
MaxStartups 10:30:60
ClientAliveInterval 300
ClientAliveCountMax 3
LogLevel VERBOSE
X11Forwarding no
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512,hmac-sha2-256
EOF
sudo chown root:root /etc/ssh/sshd_config /etc/ssh/sshd_config.d/90-cis-hardening.conf
sudo chmod 600 /etc/ssh/sshd_config /etc/ssh/sshd_config.d/90-cis-hardening.conf
sudo sshd -t
sudo systemctl reload ssh.service

echo "[7/9] Hardening sudo log, su restriction, password aging, PAM faillock/pwhistory, and shell umask/TMOUT..."
echo 'Defaults logfile="/var/log/sudo.log"' | sudo tee /etc/sudoers.d/90-cis-sudo-log >/dev/null
sudo chmod 440 /etc/sudoers.d/90-cis-sudo-log
sudo visudo -cf /etc/sudoers.d/90-cis-sudo-log

sudo groupadd -f sugroup
if ! grep -q "pam_wheel.so use_uid group=sugroup" /etc/pam.d/su; then
  echo "auth required pam_wheel.so use_uid group=sugroup" | sudo tee -a /etc/pam.d/su >/dev/null
fi

sudo sed -i 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS   365/' /etc/login.defs
sudo sed -i 's/^PASS_MIN_DAYS.*/PASS_MIN_DAYS   1/' /etc/login.defs
sudo sed -i 's/^PASS_WARN_AGE.*/PASS_WARN_AGE   7/' /etc/login.defs
sudo sed -i 's/^UMASK.*/UMASK           027/' /etc/login.defs
sudo useradd -D -f 30

cat <<'EOF' | sudo tee /etc/security/faillock.conf >/dev/null
deny = 5
unlock_time = 900
even_deny_root
EOF

cat <<'EOF' | sudo tee /etc/security/pwhistory.conf >/dev/null
remember = 24
enforce_for_root
EOF

sudo touch /etc/security/opasswd
sudo chown root:root /etc/security/opasswd
sudo chmod 600 /etc/security/opasswd

cat <<'EOF' | sudo tee /etc/profile.d/90-cis-shell.sh >/dev/null
umask 027
readonly TMOUT=900
export TMOUT
EOF
sudo chmod 644 /etc/profile.d/90-cis-shell.sh

echo "[8/9] Configuring journald rotation, rsyslog creation mode, and auditd..."
sudo mkdir -p /etc/systemd/journald.conf.d
cat <<'EOF' | sudo tee /etc/systemd/journald.conf.d/90-cis.conf >/dev/null
[Journal]
SystemMaxUse=1G
SystemKeepFree=500M
RuntimeMaxUse=200M
MaxFileSec=1month
Compress=yes
EOF
sudo systemctl restart systemd-journald || true

if [[ -d /etc/rsyslog.d ]]; then
  echo '$FileCreateMode 0640' | sudo tee /etc/rsyslog.d/90-cis-mode.conf >/dev/null
  sudo systemctl restart rsyslog >/dev/null 2>&1 || true
fi

sudo systemctl enable --now auditd
sudo chown root:root /sbin/auditctl /sbin/aureport /sbin/ausearch /sbin/autrace /sbin/auditd /sbin/augenrules 2>/dev/null || true

echo "[9/9] Tightening /var/log permissions (preserving Wazuh & Highpass logs)..."
sudo find /var/log -maxdepth 2 -type f -perm /037 -exec chmod g-wx,o-rwx {} + 2>/dev/null || true
sudo chmod 644 /opt/highpass/logs/edge_access.json 2>/dev/null || true

echo "CIS_HARDENING_APPLIED=1"

echo "[10/12] Configuring CIS pwquality, password aging for existing users, root umask, and opasswd..."
cat <<'EOF' | sudo tee /etc/security/pwquality.conf.d/90-cis.conf >/dev/null
difok = 2
minlen = 14
minclass = 4
maxrepeat = 3
maxsequence = 3
EOF
sudo mkdir -p /etc/security/pwquality.conf.d
sudo tee /etc/security/pwquality.conf >/dev/null <<'EOF'
difok = 2
minlen = 14
minclass = 4
maxrepeat = 3
maxsequence = 3
EOF

sudo sed -i 's/ nullok//g' /etc/pam.d/common-auth
sudo chage --mindays 1 --maxdays 365 --warndays 7 --inactive 30 hpadmin 2>/dev/null || true
sudo chage --mindays 1 --maxdays 365 --warndays 7 --inactive 30 root 2>/dev/null || true
sudo touch /etc/security/opasswd /etc/security/opasswd.old /var/log/sudo.log
sudo chown root:root /etc/security/opasswd /etc/security/opasswd.old /var/log/sudo.log
sudo chmod 600 /etc/security/opasswd /etc/security/opasswd.old /var/log/sudo.log
for rf in /root/.bashrc /root/.profile; do
  if ! sudo grep -q "^umask 027" "$rf" 2>/dev/null; then
    echo "umask 027" | sudo tee -a "$rf" >/dev/null
  fi
done
sudo apt-get purge -y -qq inetutils-telnet telnet tnftp ftp >/dev/null 2>&1 || true

echo "[11/12] Configuring CIS auditd policy, ruleset (50-cis.rules), tool modes, and AIDE integrity..."
sudo sed -i 's/^max_log_file_action.*/max_log_file_action = keep_logs/' /etc/audit/auditd.conf
sudo sed -i 's/^space_left_action.*/space_left_action = email/' /etc/audit/auditd.conf
sudo sed -i 's/^action_mail_acct.*/action_mail_acct = root/' /etc/audit/auditd.conf
sudo sed -i 's/^admin_space_left_action.*/admin_space_left_action = single/' /etc/audit/auditd.conf
sudo sed -i 's/^disk_full_action.*/disk_full_action = single/' /etc/audit/auditd.conf
sudo sed -i 's/^disk_error_action.*/disk_error_action = single/' /etc/audit/auditd.conf

cat <<'EOF' | sudo tee /etc/audit/rules.d/50-cis-hardening.rules >/dev/null
-w /etc/sudoers -p wa -k scope
-w /etc/sudoers.d -p wa -k scope
-a always,exit -F arch=b64 -C euid!=uid -F auid!=unset -S execve -k user_emulation
-a always,exit -F arch=b32 -C euid!=uid -F auid!=unset -S execve -k user_emulation
-w /var/log/sudo.log -p wa -k sudo_log_file
-a always,exit -F arch=b64 -S adjtimex,settimeofday,clock_settime -k time-change
-a always,exit -F arch=b32 -S adjtimex,settimeofday,clock_settime -k time-change
-w /etc/localtime -p wa -k time-change
-a always,exit -F arch=b64 -S sethostname,setdomainname -k system-locale
-a always,exit -F arch=b32 -S sethostname,setdomainname -k system-locale
-w /etc/issue -p wa -k system-locale
-w /etc/issue.net -p wa -k system-locale
-w /etc/hosts -p wa -k system-locale
-w /etc/networks -p wa -k system-locale
-w /etc/network -p wa -k system-locale
-w /etc/netplan -p wa -k system-locale
-a always,exit -F arch=b64 -S creat,open,openat,truncate,ftruncate -F exit=-EACCES -F auid>=1000 -F auid!=unset -k access
-a always,exit -F arch=b64 -S creat,open,openat,truncate,ftruncate -F exit=-EPERM -F auid>=1000 -F auid!=unset -k access
-a always,exit -F arch=b32 -S creat,open,openat,truncate,ftruncate -F exit=-EACCES -F auid>=1000 -F auid!=unset -k access
-a always,exit -F arch=b32 -S creat,open,openat,truncate,ftruncate -F exit=-EPERM -F auid>=1000 -F auid!=unset -k access
-w /etc/group -p wa -k identity
-w /etc/passwd -p wa -k identity
-w /etc/gshadow -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/security/opasswd -p wa -k identity
-w /etc/nsswitch.conf -p wa -k identity
-w /etc/pam.conf -p wa -k identity
-w /etc/pam.d -p wa -k identity
-a always,exit -F arch=b64 -S chmod,fchmod,fchmodat -F auid>=1000 -F auid!=unset -k perm_mod
-a always,exit -F arch=b64 -S chown,fchown,lchown,fchownat -F auid>=1000 -F auid!=unset -k perm_mod
-a always,exit -F arch=b32 -S chmod,fchmod,fchmodat -F auid>=1000 -F auid!=unset -k perm_mod
-a always,exit -F arch=b32 -S chown,fchown,lchown,fchownat -F auid>=1000 -F auid!=unset -k perm_mod
-a always,exit -F arch=b64 -S setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr -F auid>=1000 -F auid!=unset -k perm_mod
-a always,exit -F arch=b32 -S setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr -F auid>=1000 -F auid!=unset -k perm_mod
-a always,exit -F arch=b64 -S mount -F auid>=1000 -F auid!=unset -k mounts
-a always,exit -F arch=b32 -S mount -F auid>=1000 -F auid!=unset -k mounts
-w /var/run/utmp -p wa -k session
-w /var/log/wtmp -p wa -k session
-w /var/log/btmp -p wa -k session
-w /var/log/lastlog -p wa -k logins
-w /var/run/faillock -p wa -k logins
-a always,exit -F arch=b64 -S rename,unlink,unlinkat,renameat -F auid>=1000 -F auid!=unset -k delete
-a always,exit -F arch=b32 -S rename,unlink,unlinkat,renameat -F auid>=1000 -F auid!=unset -k delete
-w /etc/apparmor/ -p wa -k MAC-policy
-w /etc/apparmor.d/ -p wa -k MAC-policy
-a always,exit -F path=/usr/bin/chcon -F perm=x -F auid>=1000 -F auid!=unset -k perm_chng
-a always,exit -F path=/usr/bin/setfacl -F perm=x -F auid>=1000 -F auid!=unset -k perm_chng
-a always,exit -F path=/usr/bin/chacl -F perm=x -F auid>=1000 -F auid!=unset -k perm_chng
-a always,exit -F path=/usr/sbin/usermod -F perm=x -F auid>=1000 -F auid!=unset -k usermod
-a always,exit -F arch=b64 -S init_module,finit_module,delete_module,create_module,query_module -F auid>=1000 -F auid!=unset -k kernel_modules
-a always,exit -F path=/usr/bin/kmod -F perm=x -F auid>=1000 -F auid!=unset -k kernel_modules
EOF
echo "-e 2" | sudo tee /etc/audit/rules.d/99-finalize.rules >/dev/null
sudo augenrules --load >/dev/null 2>&1 || true
sudo chmod 750 /sbin/auditctl /sbin/aureport /sbin/ausearch /sbin/autrace /sbin/auditd /sbin/augenrules 2>/dev/null || true

if [[ -f /etc/aide/aide.conf ]] && ! sudo grep -q "/sbin/auditctl" /etc/aide/aide.conf; then
  cat <<'EOF' | sudo tee -a /etc/aide/aide.conf >/dev/null
/sbin/auditctl p+i+n+u+g+s+b+acl+xattrs+sha512
/sbin/auditd p+i+n+u+g+s+b+acl+xattrs+sha512
/sbin/ausearch p+i+n+u+g+s+b+acl+xattrs+sha512
/sbin/aureport p+i+n+u+g+s+b+acl+xattrs+sha512
/sbin/autrace p+i+n+u+g+s+b+acl+xattrs+sha512
/sbin/augenrules p+i+n+u+g+s+b+acl+xattrs+sha512
EOF
fi

echo "[12/12] CIS Round 2 complete!"
echo "CIS_ROUND2_APPLIED=1"
