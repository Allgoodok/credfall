# Ideas

Things noticed while building that are not in the plan. None is built.

## More places a credential can sit

- `GH_ENTERPRISE_TOKEN` and `GITHUB_ENTERPRISE_TOKEN` in the environment.
- A git credential file at a custom path, set with `credential.helper = store --file PATH` in `~/.gitconfig`.
- `~/.docker/config.json`, which can hold a GitHub token for `ghcr.io`.
- `web_identity_token_file` in an AWS profile.
- `CertificateFile` and `IdentityAgent` in the SSH config. `IdentityAgent` often points to a password manager's agent, which would explain a key that isn't in a file.
- `AWS_PROFILE`: mark the profile that commands use by default.

## Output

- Say which SSH keys a `Host *` block offers to every server.
- Group hosts that share a key and a jump host, for configs with hundreds of servers.
