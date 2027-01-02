#!/usr/bin/env bash
# A throwaway sshd on 127.0.0.1:2222 and 127.0.0.2:2222 for the connection tests (#17, #18,
# `apps/dca/tests/connect.rs`).
# Run as root on a disposable machine or CI runner: it adds users and a PAM service.
#
#   sshable-pw    password (keyboard-interactive)
#   sshable-retry password with one authentication attempt per connection
#   sshable-totp  password, then a TOTP code (pam_google_authenticator)
#   sshable-key   the passphrase-protected test key in packages/native/tests/fixtures
#   sshable-sk    the FIDO2 test keys in packages/native/tests/fixtures, one of them only with its PIN
#   sshable-key-sk the passphrase-protected key, then a FIDO2 key on top
#   sshable-pw-sk  password, then a FIDO2 key on top
#   sshable-token the P-256 test key the tests import into a SoftHSM token (PKCS#11)
#
# Needs openssh-server, libpam-google-authenticator, openssl and softhsm2; the reconnect test also
# runs `sudo -n iptables`. Stop it with
# `kill "$(cat /run/sshable-sshd.pid)"`.
set -euo pipefail

if [[ ${EUID} -ne 0 ]]; then
  echo "Run as root: sudo bash $0" >&2
  exit 1
fi

root="$(cd "$(dirname "$0")/../.." && pwd)"
port="${SSHABLE_TEST_PORT:-2222}"
password="sshable test password"
# RFC 6238's SHA-1 test secret, as in the tests.
totp="GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
fixture="${root}/packages/native/tests/fixtures/ed25519-passphrase"
token="${root}/packages/native/tests/fixtures/p256-token.pem"

for user in sshable-pw sshable-retry sshable-banner sshable-delay sshable-totp sshable-key sshable-sk sshable-key-sk sshable-pw-sk sshable-token; do
  id "${user}" >/dev/null 2>&1 || useradd --create-home --shell /bin/sh "${user}"
  echo "${user}:${password}" | chpasswd
done

printf '%s\n' 'SSHable integration test environment.' >/run/sshable-test-banner

home="$(getent passwd sshable-totp | cut -d: -f6)"
printf '%s\n" WINDOW_SIZE 3\n" TOTP_AUTH\n' "${totp}" >"${home}/.google_authenticator"
chown sshable-totp: "${home}/.google_authenticator"
chmod 400 "${home}/.google_authenticator"

home="$(getent passwd sshable-key | cut -d: -f6)"
install -d -m 700 -o sshable-key -g sshable-key "${home}/.ssh"
# ssh-keygen reads only private key files no one else can read; git checks them out 0644.
copy="$(mktemp)"
install -m 600 "${fixture}" "${copy}"
ssh-keygen -y -P "open sesame" -f "${copy}" >"${home}/.ssh/authorized_keys"
rm -f "${copy}"
chown sshable-key: "${home}/.ssh/authorized_keys"
chmod 600 "${home}/.ssh/authorized_keys"

home="$(getent passwd sshable-sk | cut -d: -f6)"
install -d -m 700 -o sshable-sk -g sshable-sk "${home}/.ssh"
install -m 600 -o sshable-sk -g sshable-sk "${root}/packages/native/tests/fixtures/security-keys.pub" \
  "${home}/.ssh/authorized_keys"

for user in sshable-key-sk sshable-pw-sk; do
  home="$(getent passwd "${user}" | cut -d: -f6)"
  install -d -m 700 -o "${user}" -g "${user}" "${home}/.ssh"
  install -m 600 -o "${user}" -g "${user}" "${root}/packages/native/tests/fixtures/security-keys.pub" \
    "${home}/.ssh/authorized_keys"
done
home="$(getent passwd sshable-key | cut -d: -f6)"
cat "${home}/.ssh/authorized_keys" >>"$(getent passwd sshable-key-sk | cut -d: -f6)/.ssh/authorized_keys"

home="$(getent passwd sshable-token | cut -d: -f6)"
install -d -m 700 -o sshable-token -g sshable-token "${home}/.ssh"
copy="$(mktemp)"
openssl pkey -in "${token}" -out "${copy}"
chmod 600 "${copy}"
ssh-keygen -y -f "${copy}" >"${home}/.ssh/authorized_keys"
rm -f "${copy}"
chown sshable-token: "${home}/.ssh/authorized_keys"
chmod 600 "${home}/.ssh/authorized_keys"

# The token: SoftHSM's default token folder, handed to the user who ran sudo, holds a token
# "sshable-test" (PIN 1234) with the P-256 test key.
owner="${SUDO_USER:-root}"
tokens=/var/lib/softhsm/tokens
# Debian keeps the configuration and token folders to the softhsm group; the tests run as the
# owner, who is not in it. The configuration holds no secret.
chmod o+rx /etc/softhsm /var/lib/softhsm
chmod o+r /etc/softhsm/softhsm2.conf
install -d -m 700 -o "${owner}" "${tokens}"
find "${tokens}" -mindepth 1 -delete
sudo -u "${owner}" softhsm2-util --init-token --free --label sshable-test --pin 1234 --so-pin 12345678 >/dev/null
copy="$(mktemp)"
install -m 600 -o "${owner}" "${token}" "${copy}"
sudo -u "${owner}" softhsm2-util --import "${copy}" --token sshable-test --label sshable --id 01 --pin 1234 >/dev/null
rm -f "${copy}"

# Before OpenSSH 9.8 sshd names its PAM service after the program, so a link gets a service of its
# own; newer versions take PAMServiceName (below).
ln -sf "$(command -v sshd || echo /usr/sbin/sshd)" /usr/local/sbin/sshable-sshd
# Only the delayed fixture waits after the password module has run.
rm -f /run/sshable-test-delay.started
cat >/usr/local/sbin/sshable-test-delay <<'SCRIPT'
#!/bin/sh
cat /proc/sys/kernel/random/uuid >/run/sshable-test-delay.started
sleep 3
SCRIPT
chmod 0755 /usr/local/sbin/sshable-test-delay
cat >/etc/pam.d/sshable-sshd <<'PAM'
auth required pam_unix.so
auth [success=1 default=ignore] pam_succeed_if.so quiet user != sshable-delay
auth required pam_exec.so quiet /usr/local/sbin/sshable-test-delay
auth required pam_google_authenticator.so nullok
account include common-account
session include common-session
PAM

hostkey=/etc/ssh/sshable_host_ed25519_key
[[ -f ${hostkey} ]] || ssh-keygen -q -t ed25519 -N "" -f "${hostkey}"
cat >/etc/ssh/sshable-sshd_config <<CONFIG
ListenAddress 127.0.0.1
# The reconnect test cuts this address off with a firewall rule, leaving the other tests alone.
ListenAddress 127.0.0.2
ListenAddress 127.0.0.3
Port ${port}
HostKey ${hostkey}
PidFile /run/sshable-sshd.pid
UsePAM yes
KbdInteractiveAuthentication yes
PasswordAuthentication no
PubkeyAuthentication yes
AuthenticationMethods keyboard-interactive
Match User sshable-key,sshable-sk,sshable-token
  AuthenticationMethods publickey
Match User sshable-key-sk
  AuthenticationMethods publickey,publickey
Match User sshable-pw-sk
  AuthenticationMethods keyboard-interactive,publickey
Match User sshable-retry
  MaxAuthTries 1
Match User sshable-banner
  Banner /run/sshable-test-banner
CONFIG

# OpenSSH 9.8 and newer refuse an address for a while after failed sign-ins, which the failure
# tests cause on purpose, and name the PAM service in the configuration instead of after the
# program (sshd-session).
for option in "PerSourcePenalties no" "PAMServiceName sshable-sshd"; do
  if /usr/local/sbin/sshable-sshd -t -f /etc/ssh/sshable-sshd_config -o "${option/ /=}" 2>/dev/null; then
    sed -i "1i ${option}" /etc/ssh/sshable-sshd_config
  fi
done

mkdir -p /run/sshd
if [[ -f /run/sshable-sshd.pid ]]; then
  kill "$(cat /run/sshable-sshd.pid)" 2>/dev/null || true
  sleep 1
fi
/usr/local/sbin/sshable-sshd -f /etc/ssh/sshable-sshd_config
echo "sshd listens on 127.0.0.1:${port}"
