# Atlas Keep user guide

Atlas Keep is Atlas's encrypted secret vault. It stores logins, TOTP seeds,
cards, identity details, API and SSH keys, browser sessions and the sudo
password. The model never receives a secret value. It receives references such
as "shop login" or "card ending 4417" and asks Keep to use the item.

## What Keep protects

- **Secrets at rest.** Each item is encrypted with AES-256-GCM under its own
  key. The vault master key is sealed by the machine's TPM2 through a systemd
  encrypted credential. A separate recovery envelope wraps the master key with
  a passphrase (PBKDF2-HMAC-SHA256, 600,000 rounds, random salt and nonce).
  Vault files contain ciphertext only. A wrong key or tampered file fails
  closed.
- **Isolation from the model.** The vault daemon runs as the dedicated
  `atlas-keep` user with an empty capability set, core dumps disabled, memory
  locked and a private state directory. The model-facing socket uses typed
  requests only. There is no `get_secret`, reveal or unlock request. Peer
  credentials on the socket reject callers other than the owner account.
- **Masked secret entry.** Secrets enter only through Keep's own no-echo
  prompt. Voice and chat cannot add a secret, unlock Keep or approve a
  dangerous action. Page text, screenshots, clipboard, logs, memory, errors
  and speech do not receive secret values.
- **Safer browser entry.** Keep owns a separate browser over a debugging pipe
  with no listening port. Before entry it checks every field and frame, rejects
  closed shadow roots and origin changes, disables page scripts, and stops on
  redirect, focus or document changes. After entry the page stays unreadable
  to the model until navigation. Cookies, storage, screenshots, clipboard and
  script evaluation are not exposed to the model.
- **Fresh approval and one-use actions.** Sensitive clicks (pay, send, delete,
  change password, email or 2FA) need fresh owner approval at every autonomy
  level. Approval binds the exact origin, item, action and task. An operation
  ID is claimed before the site is touched and is never reused. A crash during
  payment leaves the operation `uncertain` and it is never retried
  automatically. Payments show merchant, real domain, amount and card; CVV is
  requested each time and never stored; spending limits and a stop switch
  apply.
- **Value-free audit and locking.** The audit log records item reference,
  action, origin, approval route and outcome, never values. The vault locks on
  idle timeout, suspend, screen lock, manual lock and service stop. Resume and
  activity do not unlock it.

## What Keep cannot protect

Keep cannot stop these cases. Its safety depends on the host and on correct
approvals:

- **Root compromise of the host.** A compromised root account can read memory,
  replace Keep or change the system. Keep cannot defend against its own host.
- **Keyloggers.** A software or hardware keylogger can capture a secret while
  you type it, including in the masked prompt.
- **A malicious destination site.** Keep checks the origin and can stop a
  redirect before entry. Once a site receives a secret, card or approval, Keep
  cannot control what that site does with it.
- **Misuse within an approved session.** If you approve an action, or an
  approved session is used as intended, Keep cannot judge intent or undo a
  harmful result. Approvals, limits and the stop switch reduce risk; they do
  not replace care.
- **Loss of both keys.** If the TPM credential is unavailable and you lose the
  recovery passphrase, the vault cannot be decrypted. Keep has no backdoor.
  A TPM-sealed credential is tied to that machine's TPM and is not a portable
  backup.

## Installed layout

The live installer places these files on the machine:

- `/usr/local/libexec/atlas-keepd`: the Keep daemon.
- `/etc/systemd/system/atlas-keep.service`: the systemd unit.
- `/etc/atlas-keep/master-key.cred`: the TPM2-sealed 32-byte master key
  (`root:root`, mode `0600`).
- `/etc/atlas-keep/service.env`: owner and allowed agent UID
  (`root:root`, mode `0600`).
- `/var/lib/atlas-keep`: vault, operations, audit and recovery files
  (`atlas-keep:atlas-keep`, mode `0700`; files mode `0600`).
- `/run/atlas-keep/agent.sock`: the owner-only peer-checked socket.

Keep works while `atlas-keep.service` is `active`. Check it with:

```bash
systemctl is-active atlas-keep.service
```

## Back up Keep

The vault is encrypted, so a copy of the state directory and its configuration
is an encrypted backup. The backup does not contain any plaintext secret. It
does contain the recovery envelope for the vault. Store the recovery
passphrase separately, not in the same place as the backup.

Back up while the service is stopped so the files are consistent:

```bash
sudo sh -c 'umask 077
systemctl stop atlas-keep.service
tar -C / -czpf /home/titan/atlas-keep-backup.tar.gz var/lib/atlas-keep etc/atlas-keep
systemctl start atlas-keep.service
chown titan:titan /home/titan/atlas-keep-backup.tar.gz'
```

Use a path only your account can read, and copy the archive to an encrypted
offline disk. The TPM-sealed credential in `etc/atlas-keep/master-key.cred`
only works on the machine whose TPM sealed it. The recovery passphrase is what
recovers the vault if the machine or TPM is lost. If you already have a
recovery passphrase, confirm it still works with:

```bash
sudo /usr/local/libexec/atlas-keepd recovery verify --owner titan --drop-to atlas-keep
```

The command prompts without echo. On success it prints
`Keep recovery passphrase verified for owner titan.` If you have not set a
recovery passphrase, set one with the installed service credential:

```bash
sudo /usr/local/libexec/atlas-keepd recovery setup \
  --owner titan --credential-dir /run/credentials/atlas-keep.service \
  --drop-to atlas-keep
```

It prompts twice without echo and prints
`Keep recovery passphrase installed and verified for owner titan.`

## Recover Keep on the same machine or TPM

Use this when the installed files are lost or damaged but the machine still has
the same TPM and the TPM-sealed credential from the backup can still be
decrypted.

1. Make sure the `atlas-keep` user exists and the daemon binary and unit are
   available.

   ```bash
   getent passwd atlas-keep >/dev/null || sudo useradd --system --user-group \
     --home-dir /var/lib/atlas-keep --shell /usr/sbin/nologin atlas-keep
   cd /home/titan/atlas-rust
   cargo build --release -p atlas-keep
   ```

2. Stop any running service, restore the backup, then reinstall the unit and
   service files. The installer reuses an existing `master-key.cred`.

   ```bash
   sudo systemctl stop atlas-keep.service 2>/dev/null || true
   sudo rm -rf /var/lib/atlas-keep /etc/atlas-keep
   sudo tar -C / -xzpf /home/titan/atlas-keep-backup.tar.gz
   sudo ./scripts/install-keep-system.sh titan
   sudo systemctl is-active atlas-keep.service
   ```

3. Verify the restored vault and recovery passphrase:

   ```bash
   python3 - <<'PY'
   import socket
   s = socket.socket(socket.AF_UNIX)
   s.connect("/run/atlas-keep/agent.sock")
   s.sendall(b'{"operation":"status"}\n')
   print(s.recv(4096).decode().strip())
   PY
   sudo /usr/local/libexec/atlas-keepd recovery verify --owner titan --drop-to atlas-keep
   ```

   The status reply must contain `"ok":true` and `"locked":false`.

## Recover Keep without the TPM credential

Use this when the machine or TPM changed, or the TPM-sealed credential no
longer works. The old credential cannot be used on another TPM. Restore the
encrypted vault, then unlock it with the recovery passphrase through Keep's
masked prompt.

1. Install the daemon binary and the `atlas-keep` user. Restore only the vault
   from the backup. Do not restore the old `master-key.cred`.

   ```bash
   getent passwd atlas-keep >/dev/null || sudo useradd --system --user-group \
     --home-dir /var/lib/atlas-keep --shell /usr/sbin/nologin atlas-keep
   cd /home/titan/atlas-rust
   cargo build --release -p atlas-keep
   sudo install -d -m 0755 /usr/local/libexec
   sudo install -m 0755 -o root -g root target/release/atlas-keepd \
     /usr/local/libexec/atlas-keepd
   sudo systemctl stop atlas-keep.service 2>/dev/null || true
   sudo rm -rf /etc/atlas-keep /var/lib/atlas-keep
   sudo tar -C / -xzpf /home/titan/atlas-keep-backup.tar.gz var/lib/atlas-keep
   ```

2. Start Keep in the owner's terminal with no TPM credential. It asks for the
   recovery passphrase without echo:

   ```bash
   sudo install -d -m 0711 -o atlas-keep -g atlas-keep /run/atlas-keep
   sudo bash -c 'ulimit -l unlimited
   exec runuser -u atlas-keep -- /usr/local/libexec/atlas-keepd serve \
     --state-dir /var/lib/atlas-keep --runtime-dir /run/atlas-keep \
     --owner titan --allowed-agent-uid 1000 --idle-lock-secs 600 \
     --credential-dir /nonexistent-keep-credential'
   ```

3. Enter the recovery passphrase at the `Keep recovery passphrase:` prompt.
   When the socket is ready, requests from the owner account work and the vault
   is unlocked. Stop this foreground daemon with `Ctrl-C`.

   ```bash
   python3 - <<'PY'
   import socket
   s = socket.socket(socket.AF_UNIX)
   s.connect("/run/atlas-keep/agent.sock")
   s.sendall(b'{"operation":"status"}\n')
   print(s.recv(4096).decode().strip())
   PY
   ```

In this version, the recovery passphrase unlocks the vault in this foreground
session. A new TPM-sealed credential is not written automatically, so after a
TPM change the systemd service does not start by itself until a new credential
is sealed. On the same machine, keep the original TPM credential and backup so
the service can restart automatically.

## Recovery limits and safe use

- Keep a current backup and a recovery passphrase you can reach when the
  machine is down.
- Do not store the recovery passphrase in the same backup archive or on the
  same disk.
- Do not copy a TPM-sealed credential to another machine; it is bound to the
  original TPM.
- Never add secrets by voice or chat. Use Keep's masked prompt only.
- If you suspect host root compromise or a keylogger, treat the stored secrets
  as exposed and rotate them from a clean machine.
