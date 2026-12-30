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

- Group hosts that share a key and a jump host, for configs with hundreds of servers.
- Show a key listed in `authorized_keys` as opening this laptop too. Today it is a note under the key.
- A flag to choose colour, for output piped into a pager.
- Give each name hidden as secret-shaped a number, so that two hidden roles in one account stay two roles.
- Say which GitHub tokens belong to the same user, without claiming they open the same things.
- Follow a `ProxyCommand` of the form `ssh -W %h:%p HOST` as a jump host. Today such a server is counted as direct, with a sentence that says so.

## After launch

- **What changed since last time.** Keep a small record of a scan, with no secrets and no real names, and print only what grew or shrank. No program that stays running: whoever wants a schedule adds a line to cron or launchd. The spec rules out scheduled scans, and what is saved needs deciding first.
- **Decoy credentials.** Recognise a decoy and label it, and leave it out of the cut, so the tool isn't fooled by one. A decoy AWS key from a known decoy service can be told from its account number, which is in the key ID. Planting decoys and receiving their alarms is another product: it changes the laptop and needs a server.
