#!/usr/bin/env bash
# The macOS side of `sshd.sh`: a throwaway sshd on 127.0.0.1:2222 for the connection tests
# (`apps/dca/tests/connect.rs`). Run as root on a disposable machine or CI runner: it adds users.
#
#   sshable-pw    password (keyboard-interactive, through macOS's own PAM service)
#   sshable-key   the passphrase-protected test key in packages/native/tests/fixtures
#   sshable-sk    the FIDO2 test keys in packages/native/tests/fixtures, one of them only with its PIN
#   sshable-key-sk the passphrase-protected key, then a FIDO2 key on top
#   sshable-pw-sk  password, then a FIDO2 key on top
#   sshable-token a new RSA key in a SoftHSM token (PKCS#11): the `ssh` of macOS 15 fails to sign with
#                 a P-256 one ("error in libcrypto")
#
# There is no TOTP user: sshd on Apple silicon loads only PAM modules built for Apple's own binaries.
# Needs `brew install softhsm`. Stop it with `kill "$(cat /var/run/sshable-sshd.pid)"`.
set -euo pipefail

if [[ ${EUID} -ne 0 ]]; then
  echo "Run as root: sudo bash $0" >&2
  exit 1
fi

root="$(cd "$(dirname "$0")/../.." && pwd)"
port="${SSHABLE_TEST_PORT:-2222}"
password="sshable test password"
fixtures="${root}/packages/native/tests/fixtures"
owner="${SUDO_USER:-root}"

for user in sshable-pw sshable-key sshable-sk sshable-key-sk sshable-pw-sk sshable-token; do
  id "${user}" >/dev/null 2>&1 || sysadminctl -addUser "${user}" -password "${password}"
  install -d -m 700 -o "${user}" -g staff "/Users/${user}" "/Users/${user}/.ssh"
  # Where Remote Login is limited to this group, PAM refuses everyone else.
  if dseditgroup -o read com.apple.access_ssh >/dev/null 2>&1; then
    dseditgroup -o edit -a "${user}" -t user com.apple.access_ssh
  fi
done

# Installs stdin as the keys user $1 signs in with.
authorize() {
  local file="/Users/$1/.ssh/authorized_keys"
  cat >"${file}"
  chown "$1:staff" "${file}"
  chmod 600 "${file}"
}

# ssh-keygen reads only private key files no one else can read; git checks them out 0644.
copy="$(mktemp)"
install -m 600 "${fixtures}/ed25519-passphrase" "${copy}"
ssh-keygen -y -P "open sesame" -f "${copy}" | authorize sshable-key
authorize sshable-sk <"${fixtures}/security-keys.pub"
authorize sshable-pw-sk <"${fixtures}/security-keys.pub"
{
  ssh-keygen -y -P "open sesame" -f "${copy}"
  cat "${fixtures}/security-keys.pub"
} | authorize sshable-key-sk
rm -f "${copy}"

# The token "sshable-test" (PIN 1234), for the user who ran sudo. Its key goes through /tmp, because
# root's own temp folder is closed to them.
copy="$(mktemp /tmp/sshable.XXXXXX)"
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "${copy}" 2>/dev/null
chmod 600 "${copy}"
ssh-keygen -y -f "${copy}" | authorize sshable-token
chown "${owner}" "${copy}"
# Homebrew's folder differs between Apple silicon and Intel.
softhsm=/opt/homebrew/bin/softhsm2-util
[[ -x ${softhsm} ]] || softhsm=/usr/local/bin/softhsm2-util
as_owner=(sudo -u "${owner}" "${softhsm}")
"${as_owner[@]}" --init-token --free --label sshable-test --pin 1234 --so-pin 12345678 >/dev/null
"${as_owner[@]}" --import "${copy}" --token sshable-test --label sshable --id 01 --pin 1234 >/dev/null
rm -f "${copy}"

hostkey=/etc/ssh/sshable_host_ed25519_key
[[ -f ${hostkey} ]] || ssh-keygen -q -t ed25519 -N "" -f "${hostkey}"
cat >/etc/ssh/sshable-sshd_config <<CONFIG
ListenAddress 127.0.0.1
Port ${port}
HostKey ${hostkey}
PidFile /var/run/sshable-sshd.pid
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
CONFIG
# The failure tests cause failed sign-ins on purpose.
if /usr/sbin/sshd -t -f /etc/ssh/sshable-sshd_config -o PerSourcePenalties=no 2>/dev/null; then
  sed -i '' $'1i\\\nPerSourcePenalties no\n' /etc/ssh/sshable-sshd_config
fi

if [[ -f /var/run/sshable-sshd.pid ]]; then
  kill "$(cat /var/run/sshable-sshd.pid)" 2>/dev/null || true
  sleep 1
fi
/usr/sbin/sshd -f /etc/ssh/sshable-sshd_config -E /var/log/sshable-sshd.log
echo "sshd listens on 127.0.0.1:${port}"
