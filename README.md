# MCP Server for KeePassXC

Gives an AI agent some tools for properly generate, store, retrieve and use passwords from a KeePassXC vault.

The agent never sees any password.

The master password is only ever typed by a human in their own terminal, never seen by the agent.

It uses keepassxc-cli — the official KeePassXC binary — for every kdbx operation, so this tool implements no crypto and never writes the vault itself.

See the [wiki](https://github.com/michaeltg17/keepassxc-mcp/wiki) for more info.

See [projects](https://github.com/users/michaeltg17/projects/10) for roadmap.

---

Built with [my AI setup](https://github.com/michaeltg17/my-AI-setup).
