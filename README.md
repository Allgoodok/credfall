# keyfall

If someone got into this laptop, what falls next?

`keyfall` reads the AWS, GitHub and SSH credentials stored in your home directory and lists what each one opens, as far as the files on the laptop say. It makes no connections and never shows a key's value.

`keyfall` is a working name and may change before the first release.

## Status

Early. This is what exists today:

- `keyfall scan` finds AWS keys and SSO sign-ins, GitHub tokens and SSH private keys, and prints them as a plain list with the roles and servers that local settings link them to.

This is planned and not built yet:

- joining the list into chains, and naming the one credential whose removal protects the most
- a picture of the result in the browser, and a `demo` command that reads nothing
- `--json` output
- searching project folders, reading an AWS permissions export, and optional online checks

There is no release yet. The output format will change.

## Example

This is a scan of an invented home directory for a made-up company. The tests build it, with keys generated on the spot.

```text
$ keyfall scan --verbose
Found 4 credentials on this laptop: 1 AWS, 1 GitHub, 2 SSH.

AWS

  AWS key AKIA…RUVA, profile "ci"
     long-term key in ~/.aws/credentials line 2
     account 1111…3333 (guessed from the key ID)
     can become role Deploy in account 1111…3333 (configured: profile "deploy", ~/.aws/config line 5)
     can become role StagingAdmin in account 4444…6666 (configured: profile "staging", ~/.aws/config line 9)
     can become role LogReader in account 1111…3333 (configured: profile "logs", ~/.aws/config line 13)
     what else it opens: unknown offline

GITHUB

  GitHub classic personal token for github.com, user acme-dev
     in ~/.config/gh/hosts.yml line 3
     long-lived
     what it opens: unknown offline

SSH

  SSH key ~/.ssh/build_key
     ssh-rsa, locked with a passphrase, SHA256:apEQZjBb7xgSFzzOTqokC3D8q3U5+2/WRE9PL/pB7eU
     opens build.example.com (alias build) as ci (configured: ~/.ssh/config line 15)

  SSH key ~/.ssh/id_ed25519
     ssh-ed25519, no passphrase, SHA256:7t6w9HsSghd9gLBLOTz6FJhscnQYaEJYDTT3Y98fbLc
     opens bastion.example.com (alias bastion) as ops (configured: ~/.ssh/config line 4)
     opens db-1.example.com (alias db-1) as ops through bastion.example.com (configured: ~/.ssh/config line 10)
     opens db-2.example.com (alias db-2) as ops through bastion.example.com (configured: ~/.ssh/config line 10)

Ignored 6 public keys (harmless on their own).
known_hosts lists 2 server keys. It shows where this laptop connected, not which key opens what.
Checked: ~/.aws/config, ~/.aws/credentials, ~/.config/gh/hosts.yml, ~/.ssh
Not on this machine: ~/.aws/cli/cache, ~/.aws/login/cache, ~/.aws/sso/cache, ~/.git-credentials, ~/.config/git/credentials, ~/.netrc
No connections were made. No key values are shown or saved.
```

## Build and run

You need Go 1.27.5 or newer.

```sh
git clone https://github.com/Allgoodok/keyfall
cd keyfall
go build ./cmd/keyfall
./keyfall
```

```text
keyfall            same as keyfall scan
keyfall scan       text result in the terminal
keyfall version

--home PATH        use another home directory
--verbose          include ignored items and reasons
```

The result is coloured when it goes to a terminal. Set `NO_COLOR` to any value to turn colour off. Output to a file or a pipe is always plain text.

The exit code is 0 when the scan finished, whatever it found. It is 1 when the scan failed, and 2 for wrong usage. Finding keys is not an error.

## How to read the result

| Words | Meaning |
|---|---|
| `configured` | A file on this laptop says so, at the line given. Nobody asked AWS or the server. |
| `guessed` | Likely, but no file says so. Two cases: an AWS account number worked out from a key ID, and an SSH key that `ssh` would try only because of its default file name. |
| `at least` | An SSO sign-in opens the accounts and roles your config lists. It may open more. |
| `unknown offline` | The files don't say. A GitHub token's reach is always unknown offline, and so is what an AWS identity may do. |
| `locked with a passphrase` | The key file is encrypted. It still counts, because a passphrase can be guessed or captured. |
| `is offered to every host ssh connects to` | The key is named under `Host *` or `Match all`. It isn't tied to one server. |
| `may still renew it without the user` | An AWS sign-in has expired, but the refresh token stored beside it has not. It still counts. |
| `[hidden: shaped like a secret]` | A profile, user or host name looked like a token or key, so it isn't shown. People paste secrets into the wrong field. |

Colour marks the kind of line, and every coloured line says the same in words (`TestListColour`):

| Colour | Lines |
|---|---|
| Bold | The first line and the section names |
| Cyan | Each credential |
| Yellow | A guess, something unknown, or something the scan couldn't check |
| Faint | What doesn't count: keys that can't work, ignored items, and the list of places checked |

`Not usable` lists keys that can't work: a temporary AWS key with no session token, or one past its stored expiry that nothing stored here can renew. `Couldn't check` lists everything the scan skipped, with the reason.

## What it reads

| Area | Places |
|---|---|
| AWS | `~/.aws/credentials`, `~/.aws/config`, `~/.aws/sso/cache`, `~/.aws/cli/cache`, `~/.aws/login/cache`, and `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN` and the older `AWS_SECURITY_TOKEN` in the environment |
| GitHub | `~/.config/gh/hosts.yml`, `~/.git-credentials`, `~/.config/git/credentials`, `~/.netrc`, and `GH_TOKEN` and `GITHUB_TOKEN` in the environment |
| SSH | Every file directly in `~/.ssh`, `~/.ssh/config` with the files it includes, and the key files that config names. Files in folders inside `~/.ssh` are read only if the config names them, and each such folder is listed under `Couldn't check` |

`AWS_SHARED_CREDENTIALS_FILE`, `AWS_CONFIG_FILE`, `AWS_LOGIN_CACHE_DIRECTORY`, `GH_CONFIG_DIR` and `XDG_CONFIG_HOME` move these places, as they do for the tools themselves.

Some details that are easy to get wrong, and that the tests cover:

- **Keys are classified by content, never by file name.** A private key named `id_rsa.pub` is found. A public key named `id_rsa` is not a credential.
- **Public keys are never findings.** They are used only to work out a private key's fingerprint.
- **An AWS access key ID alone is an identifier, not a secret.** It counts only with its secret key beside it.
- **Documentation examples and placeholders are ignored**, such as a key ID ending in `EXAMPLE`, `<token>` or `changeme`.
- **AWS role chains** are followed through `source_profile`, up to 20 profiles deep, and stop at a loop.
- **An expired AWS sign-in with a live refresh token still counts.** Whoever holds the files can renew it.
- **SSH config** is read the way `ssh` reads it: the first value wins, `IdentityFile` collects, `Host` patterns and `!` negation apply, names are case-sensitive, quotes group words, and `ProxyJump` is followed. `Host *` is a default, not a server: a key it names is listed as offered to every host.
- **An `IdentityFile` that names a public key** links the host to the private key, if that key is in a file on the laptop. If it isn't, the host is listed under `Private half held elsewhere`.
- **`known_hosts` never links a key to a server.** It shows where the laptop connected, not which key was used.

## What it never does

Each line names the test that checks it. Run them with `go test ./...`.

- **It never prints a value from a field that holds a secret.** `TestBlocker1NoSecretIsEverPrinted` builds a home directory with a unique generated value in every place a secret can sit, including broken files. It runs every command, then searches everything printed for each value, for its base64, hexadecimal, URL-encoded and byte-list forms, and for any eight characters of it in a row. AWS key IDs are shown as `AKIA…RUVA`.
- **A name that is shaped like a secret is hidden.** The same test puts tokens where profile, user and host names belong. This part is a rule of thumb (`TestLooksLikeSecret`): it catches known token prefixes, long hexadecimal strings and long random-looking strings. A password that looks like an ordinary word, typed into a name field, would be shown as a name.
- **It never changes anything.** `TestBlocker6NothingIsChanged` hashes the home directory before and after every command.
- **It never runs another program.** `credential_process`, `Match exec` and `ProxyCommand` lines are reported and never run (`TestCredentialProcessIsNeverRun`, `TestMatchBlocks`). No code in the scan may import `os/exec` (`TestBlocker5Imports`).
- **The scan has no networking code.** The same import test fails if the scan code imports `net` or `net/http` directly. A test that watches a running scan for connections is planned and not written yet.
- **It needs no administrator rights**, and opens regular files only: never a device, a socket or a named pipe.
- **With `--home`, nothing outside that directory is read or listed**, not even through a link or an `Include` pattern (`TestConfinedScanNeverLooksOutside`, `TestIncludeThroughALinkedFolder`). An empty `--home` is refused, and never falls back to the real home directory.

## What it can't see

The list is a lower bound, not the whole picture.

- Keys held in the macOS Keychain, another OS keychain, a password manager or `ssh-agent`. When `hosts.yml` or an SSH config points to one of these, the scan says so under `Couldn't check` or `Private half held elsewhere`.
- Anything past an `unknown`: what a GitHub token can reach, what an AWS identity or role is allowed to do, and whether a role really accepts the key that the config pairs it with.
- Other clouds and services, browser sessions, and keys in project folders such as `.env` files.
- Servers you reach by typing a host name that isn't in `~/.ssh/config`.
- SSH `Match` blocks other than `Match all`. Their conditions can't be checked without running `ssh`, so they are skipped. A key named only in one is still listed, with a note.
- `GH_ENTERPRISE_TOKEN` and `GITHUB_ENTERPRISE_TOKEN` in the environment, and which profile `AWS_PROFILE` selects.

## Other tools

- [`blastradius`](https://github.com/howardhsieh/blastradius) covers many more services than `keyfall` does, can check with each service what a key is allowed to do, and writes SARIF. If you want breadth, start there. `keyfall` covers three areas and tries to go further inside them without connecting: AWS role chains, SSO sessions, SSH config with jump hosts, and matching private keys to public halves by content.
- [GitGuardian](https://www.gitguardian.com) and its `ggshield` scanner look for secrets in code, commits and files, across hundreds of secret types. That answers "where did I leak a secret?". `keyfall` asks a different question: "what do the credentials on this machine open?".

## Development

```sh
go test ./...
go test -tags sandbox ./...     # a build that refuses to run without --home
go vet ./...
```

Tests never read a real home directory. Each one builds an invented home in a temporary folder and passes it with `--home`. Every key and token in a test is generated when the test runs, so nothing that looks like a real secret is stored in this repository.

## Licence

Apache-2.0. See [LICENSE](LICENSE).
