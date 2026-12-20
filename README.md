# pve-agent

MCP server that relays Proxmox VE API and SSH operations to an AI agent.
It carries no operating conventions of its own: which guests exist, which
SSH user to use, and which systemd units may be controlled
(`ssh.unit_pattern`) are all operator configuration. Site-specific
operating rules (user layout, service naming, guest templates) live in
separate operator documentation, not in this repository.

- [docs/admin.md](docs/admin.md): token management page (`/admin/tokens`), named MCP tokens (with optional allowed-path scopes), OAuth connections, state file
- [docs/network.md](docs/network.md): how `pve_create_vm` assigns addresses
- [docs/relay.md](docs/relay.md): generic MCP relay (`mcp_relays`, `/relay/<name>/mcp`) over SSH direct-tcpip, with tool allowlists and per-token path scopes
- [docs/deploy.md](docs/deploy.md): push-to-deploy via GitHub Actions and a systemd timer
- [deploy/](deploy/): example systemd unit, env file, and the release updater
