# Deployment assets

Only secret-free operational templates (host keys, systemd/launchd templates, `config.toml.example`, `installimage.conf`, and `data-bundles/`) are tracked via allowlist in `.gitignore`. Local secrets, logs, tunnel credentials, and built UKI artifacts stay untracked. Tracked units are operator snapshots, not auto-deployed.
