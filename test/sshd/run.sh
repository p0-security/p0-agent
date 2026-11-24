#!/usr/bin/env bash
# Runs p0-ssh-agent against a real sshd inside a container, as root.
#
#   GOOS=linux CGO_ENABLED=0 go build -o dist/p0-ssh-agent ./cmd
#   docker run --rm -v "$PWD:/src:ro" ubuntu:24.04 /src/test/sshd/run.sh /src/dist/p0-ssh-agent
#
# Cases: a login with the request's certificate, a refusal for another
# request id, a plain ssh login with a run-as certificate that lands as the
# run-as user, and a refusal after revoke.
set -euo pipefail

agent=$1
user=alice
run_as=deploy
work=$(mktemp -d)

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

install_packages() {
  if command -v apt-get >/dev/null; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq openssh-server openssh-client sudo procps passwd >/dev/null
  else
    dnf install -y -q openssh-server openssh-clients sudo procps-ng shadow-utils
  fi
}

start_sshd() {
  ssh-keygen -A
  mkdir -p /run/sshd
  # A container can't set the login uid, so a required pam_loginuid refuses
  # every login.
  sed -i -E 's/^session\s+required\s+pam_loginuid\.so/session optional pam_loginuid.so/' /etc/pam.d/sshd
  /usr/sbin/sshd
}

agent_cmd() {
  "$agent" command --username "$user" "$@" >"$work/agent.log" 2>&1 || {
    cat "$work/agent.log" >&2
    fail "agent command $*"
  }
}

# cert <name> <request id> signs a copy of the user key for one request. The
# OpenSSH 8.2 client (Ubuntu 20.04) only pairs a CertificateFile with its key
# when the key's .pub sits beside it, so each copy gets one.
cert() {
  cp "$work/user" "$work/$1"
  cp "$work/user.pub" "$work/$1.pub"
  ssh-keygen -q -s "$work/ca" -I "$2" -n "$2" -V -1m:+10m "$work/$1.pub"
}

login() {
  local identity=$1
  shift
  ssh -i "$work/$identity" -o CertificateFile="$work/$identity-cert.pub" \
    -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
    "$user@127.0.0.1" "$@"
}

install_packages
start_sshd
ssh -V

ssh-keygen -q -t ecdsa -b 256 -N '' -f "$work/ca"
ssh-keygen -q -t ed25519 -N '' -f "$work/user"
ca_key=$(cat "$work/ca.pub")
cert granted req-granted
cert other req-other
cert runas req-runas

useradd -m -s /bin/bash "$run_as"

agent_cmd --command provisionUser --request-id req-granted
agent_cmd --command provisionCAKeys --request-id req-granted --ca-public-key "$ca_key"

[ "$(login granted id -un)" = "$user" ] || fail "login with the request's certificate"
echo "PASS: login with the request's certificate"

if login other true; then fail "login with another request's certificate"; fi
echo "PASS: refusal for another request id"

agent_cmd --command provisionCAKeys --request-id req-runas --ca-public-key "$ca_key" --run-as "$run_as"
agent_cmd --command provisionSudo --request-id req-runas --run-as "$run_as"
# No remote command: the forced command on the grant line starts the run-as
# user's login shell, which reads its commands from stdin.
[ "$(echo 'id -un' | login runas)" = "$run_as" ] || fail "run-as login"
echo "PASS: run-as login lands as $run_as"

agent_cmd --command provisionSession --action revoke --request-id req-granted
agent_cmd --command provisionCAKeys --action revoke --request-id req-granted
agent_cmd --command provisionSudo --action revoke --request-id req-granted
if login granted true; then fail "login after revoke"; fi
echo "PASS: refusal after revoke"
