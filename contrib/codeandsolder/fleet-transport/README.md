# NAT-isolated fleet origins

A fleet origin behind NAT (for example Debian WSL) must participate in the
same coordinator transaction as directly reachable hosts. Do not run a
separate updater, bypass a closed generation, or omit it from the inventory.
Use a dedicated outbound SSH connection carrying a loopback-only reverse
forward. The original controller and participant journals remain the only
decision authorities.

## Origin provisioning

As root, install the two reviewed systemd units in
`/etc/systemd/system/`, the provided `sshd.conf` at
`/etc/sccache/fleet-transport/sshd.conf`, and the reviewed
`fleet/ssh-origin-command` at `/usr/local/libexec/fleet/ssh-origin-command`
(mode 0755, root-owned). The configuration directory is mode 0700,
root-owned. Install the matching release updater and its root-owned host
settings as in the main host provisioning guide. The local SSH endpoint
binds only loopback, uses the existing host Ed25519 key, permits only
forced-command root public-key authentication, and disables all forwarding.

Generate a dedicated Ed25519 key at
`/etc/sccache/fleet-transport/tunnel_ed25519` on the origin, and a separate
controller key at `/etc/sccache/fleet-transport/controller_ed25519` on the
controller. Never copy their private keys between machines. Obtain each
host's public host key through an authenticated administrative channel,
not trust-on-first-use. On the origin, put the controller host key into
`known_hosts` with alias `sccache-fleet-controller`. Put the controller's
dedicated public key into `authorized_keys`, prefixed by:

```text
restrict,command="/usr/local/libexec/fleet/ssh-origin-command"
```

The prefix and public key belong on one line. Both files are root-owned
mode 0600. Set `tunnel.conf` (mode 0600) to:

```sshconfig
Host fleet-controller
    HostName CONTROLLER_REACHABLE_ADDRESS
    HostKeyAlias sccache-fleet-controller
    User sccache-fleet-tunnel
    IdentityFile /etc/sccache/fleet-transport/tunnel_ed25519
    UserKnownHostsFile /etc/sccache/fleet-transport/known_hosts
    GlobalKnownHostsFile /dev/null
    IdentitiesOnly yes
    StrictHostKeyChecking yes
    BatchMode yes
    ServerAliveInterval 15
    ServerAliveCountMax 3
    ExitOnForwardFailure yes
    RemoteForward 127.0.0.1:10609 127.0.0.1:10609
```

The shipped units use Debian's sshd path; adjust that path for the host
distribution if necessary. Check the effective SSH configuration and
validate the units before enabling them.

## Controller provisioning

Use a dedicated unprivileged system account with a nologin shell and home
`/var/lib/sccache-fleet-tunnel`. Install the origin's tunnel public key
into its protected `.ssh/authorized_keys`, prefixed by:

```text
restrict,port-forwarding,permitlisten="127.0.0.1:10609"
```

Install `controller-tunnel.conf` into the controller's SSH server drop-in
directory, validate with `sshd -t` and check the effective match using
`sshd -T -C user=sccache-fleet-tunnel,host=CONTROLLER,addr=ORIGIN_ADDRESS`.
Reload the existing SSH server, preserving its other users and routes.
The tunnel account cannot open sessions, authenticate by password, create
local forwards, or listen anywhere except the designated loopback port.

Install the origin's public host key in
`/etc/sccache/fleet-transport/origin_known_hosts` with alias
`sccache-wsl-origin`, and create the controller's root-owned mode-0600
`/etc/sccache/fleet-ssh.conf`:

```sshconfig
Host sccache-wsl
    HostName 127.0.0.1
    Port 10609
    User root
    HostKeyAlias sccache-wsl-origin
    IdentityFile /etc/sccache/fleet-transport/controller_ed25519
    UserKnownHostsFile /etc/sccache/fleet-transport/origin_known_hosts
    GlobalKnownHostsFile /dev/null
    IdentitiesOnly yes
    StrictHostKeyChecking yes
    BatchMode yes
Host *
    Include /root/.ssh/config
    Include /etc/ssh/ssh_config
```

Include the existing root SSH settings only if present and trusted. The
coordinator uses this dedicated configuration automatically, or accepts an
explicit absolute `--ssh-config FILE`. It records the selection in the
transaction journal for recovery. Add `origin sccache-wsl` to the complete
fleet inventory. For additional NAT origins allocate distinct accounts,
key pairs, aliases and controller loopback ports.

On the origin, run `systemctl daemon-reload` and enable/start
`sccache-fleet-origin-sshd.service` and `sccache-fleet-origin-tunnel.service`.
Verify the controller's loopback listener and both pinned keys. Confirm a
normal remote command (such as `id`) is rejected and the authorized
participant protocol reaches the reviewed updater. An unreachable tunnel
is a missing participant, not permission to proceed without that origin;
the coordinator must retain or abort its durable transaction as usual.
