# P0 SSH Agent Scripts

This package runs the provisioning commands P0 sends to a node. The agent runs as root.

## Commands

| Command | Grant | Revoke |
| --- | --- | --- |
| `provisionUser` | Creates the account if it doesn't exist | Does nothing |
| `provisionCAKeys` | Trusts the P0 CA for the request in the user's key file, clears the account expiry | Removes the request's entry, expires the account (`chage -E 0`) |
| `provisionSudo` | Adds the request's sudoers rule to `/etc/sudoers-p0`, for full sudo or a run-as user | Removes the request's sudoers rule |
| `provisionSession` | Not supported | Ends every process the user runs |

A revoke that can't remove access fails, so P0 marks the request errored for manual cleanup. It never warns and succeeds.

## Key files

- The grant line is `cert-authority,principals="<request id>" <CA public key>`, under a `# RequestID: <request id>` comment.
- The key files are the ones `sshd -T -C user=<user>,host=localhost,addr=127.0.0.1` lists in the user's home, so `authorized_keys2` counts too. A grant fails when sshd reads no key file in the home, for example with a central `AuthorizedKeysFile`.
- At every grant and revoke each of those files keeps only P0 entries. A grant also drops entries for any other CA key.
- Key files and `~/.ssh` are read and written as the user, never as root. A symlinked key file or `~/.ssh` is refused.
- Revoke removes entries by request id alone, in key files and in sudoers. Other requests' entries stay.

## Run-as

A request with `runAsUser` lets the requester switch to that account and nothing else. The requester still logs in as their own account.

- Both `provisionCAKeys` and `provisionSudo` grants take `runAsUser`. Each fails when the name isn't a valid account name (`^[a-z_][a-z0-9_-]{0,31}$`) or the account doesn't exist. `root` is allowed.
- The grant line gets a forced command: `cert-authority,principals="<request id>",command="sudo -iu <user>" <CA public key>`. sshd runs it for every login with that request's certificate, so the requester lands in the run-as user's login shell. A remote command, `scp` or `sftp` runs that shell instead.
- The sudoers rule is `<user> ALL=(<run-as user>) NOPASSWD: ALL`, so `sudo` allows that user only and no `-g`. With `sudo` also set, the rule stays full sudo.
- The agent only looks up the run-as account. It writes nothing into it.
- Revoke needs no `runAsUser`. It removes the request's entries by request id.

## Testing

`Node` is the seam between the commands and the machine. `SystemNode()` is the real node. Tests build a `Node` rooted in a temporary directory, run the key file commands for real there, and answer the root commands (`sshd`, `chage`, `pgrep`, `pkill`) themselves. See `provision_test.go`.

```bash
go test ./scripts/
```
