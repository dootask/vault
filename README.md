# Team Credential & Secret Vault

A security-first team password, API key, certificate, and shared 2FA (TOTP) vault plugin for DooTask.

## Highlights

- **Multi-Vault RBAC**: Organize credentials into isolated vaults (e.g. DevOps Production, Media & Marketing, Finance) and grant per-vault `viewer`, `editor`, or `admin` roles to DooTask users and departments.
- **5 Credential Types & Password Generator**: Store Web/SaaS logins, API Keys/Tokens, Server/Database connections, SSL Certificates/Keys, and Secure Notes with a built-in strong password generator.
- **Shared TOTP 2FA Authenticator**: Paste a Base32 secret or `otpauth://totp/...` URI to compute live RFC 6238 6-digit codes with a 30-second countdown ring—no more chasing admins for SMS/authenticator codes on shared team accounts.
- **AES-256-GCM Encryption & Immutable Audit**: All secrets are encrypted server-side with unique 12-byte IVs and authenticated tags before hitting SQLite. List endpoints never expose plaintext; every reveal, copy, TOTP read, edit, or permission change is synchronously logged.
- **Expiry Rotation Alerts**: Set expiration/rotation dates and advance reminder days. Background scans push alert cards via DooTask bot (never containing plaintext secrets), update the menu badge count, and support one-click rotation task creation.
