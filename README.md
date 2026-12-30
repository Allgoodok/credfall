# credfall

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/demo-dark.png">
  <img src="docs/demo-light.png" width="1200" alt="The picture from credfall demo. One laptop on the left holds four keys. Lines lead from each key to what it opens: an AWS key to an identity and three roles, a GitHub token to a user, two SSH keys to a build server, a bastion and two database servers behind it. Question marks stand for what can't be known offline. The header says: 4 keys. At least 12 things fall. Cut one and at least 7 are protected. The AWS key is marked: cut this first.">
</picture>

If someone got into this laptop, what falls next?

`credfall` reads the AWS, GitHub and SSH credentials stored in your home directory and shows what each one opens, as far as the files on the laptop say, and which one to get rid of first. It makes no connections and never shows a key's value.

The picture above is `credfall demo`: an invented company, Acme Robotics. Nothing in it comes from a real machine.

## Install and run

You need Go 1.27.5 or newer. There is no release to download yet.

```sh
go install github.com/Allgoodok/credfall/cmd/credfall@latest
```

Or build it from the source:

```sh
git clone https://github.com/Allgoodok/credfall
cd credfall
go build ./cmd/credfall
```

Then, in this order:

```sh
credfall demo     # the invented company, as text and as a picture. Reads nothing.
credfall          # your laptop, as text in the terminal
credfall map      # your laptop, as the picture in your browser
```

```text
credfall            same as credfall scan
credfall scan       text result in the terminal
credfall map        the picture, in the browser
credfall demo       an invented company, as text and picture; reads nothing
credfall version

--home PATH         use another home directory
--json              machine-readable result, for scan
--share             replace all real names, for screenshots
--verbose           include ignored items and reasons
--no-open           map and demo: print the address of the picture,
                    and don't start a browser
```

The text result is coloured when it goes to a terminal. Set `NO_COLOR` to any value to turn colour off. Output to a file or a pipe is always plain text.

The exit code is 0 when the scan finished, whatever it found. It is 1 when the scan failed, and 2 for wrong usage. Finding keys is not an error.

The output, the JSON included, may still change before the first release.

## The picture

`credfall map` draws the result of a scan. `credfall demo` draws Acme Robotics, and prints the same thing as text first. A test checks that the demo is exactly what a scan of Acme's invented home directory gives (`TestScanOfAcmeGivesTheDemo`).

It reads from left to right: the laptop, the keys on it, the identities and servers they log in to, what is reached from there, and a `?` wherever the files don't say what comes next.

- **The header** gives the totals: `4 keys. At least 12 things fall.` and `Cut one and at least 7 are protected.` "At least" appears whenever a `?` is counted.
- **The best cut** is the one strongly coloured box, with `Cut this first` written over it. The button **Cut this** takes it away: everything that can no longer be reached is faded and struck through, and the header says how many things that is. **Restore** brings it back.
- **Any key can be cut** by clicking it, and restored by clicking it again or pressing Escape. One key is cut at a time.
- **Clicking a line or a box** shows, under the picture, what it is, which file and line say so, and how sure that is. A key also shows its advice.
- **The line style says how a link is known**, and the legend under the picture says the same in words: solid for what was found on the laptop, dashed for what a settings file says and nobody tested, dotted for what was worked out. A line that stands for several steps is drawn as the least sure of them. Nothing is told by colour alone.
- **With more than 40 boxes**, three or more roles or servers under the same parent are folded into one box such as `14 roles`. Click it to open it. While it is closed, a cut that protects only some of them is written on the box, as in `44 of 45 protected by the cut`.
- It works with the keyboard: Tab moves between the button, the boxes and the lines, Enter or Space cuts or opens, Escape restores. It follows the light or dark setting of the system, and doesn't animate when the system asks for reduced motion.

The cutting, the restoring, the keys and the groups are checked by running the page's own script in a JavaScript engine and pressing its buttons (`TestThePageCutsAndRestores`). The layout, the colours and the animation were checked by eye in a browser, and no test covers them.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/demo-cut-dark.png">
  <img src="docs/demo-cut-light.png" width="1200" alt="The same picture after Cut this was pressed. The AWS key, its identity, the three roles and their question marks are faded and struck through. The header says: AWS key AKIA…ACME, profile ci. Without it, at least 7 of the 12 things can't be reached. The advice for that key is shown under the picture.">
</picture>

A server that can't be reached with the key files on the laptop is drawn faintly under its key, and isn't counted: one behind a jump host that no key file opens, or two servers that are set to jump through each other. A jump host that no key file opens is not drawn. The text result names it.

`credfall map --share` draws the picture with every real name replaced, and its footer says `credfall, names replaced`. Use that for a screenshot.

### How the picture gets to the browser

**To show the picture, `credfall` opens a connection inside this laptop: your browser asks a small web server that `credfall` runs on the address `127.0.0.1`, which only programs on this machine can reach.** Nothing is sent to another machine, and the page loads nothing from the internet. This is the only connection the tool makes, and `scan` makes none at all.

- The server listens on `127.0.0.1` and a port picked at random, never on an address other machines can reach (`TestListenerIsLoopback`). In CI on Linux, `TestBlocker4ThePictureStaysOnThisLaptop` runs `map` and `demo` under `strace`, fetches the page, stops the program and reads the trace: the only address in it may be `127.0.0.1`, the program may connect to nothing at all, and there may be no IPv6 socket.
- The address that is printed or opened holds a random token of 256 bits, which works once. It is swapped for a cookie that scripts can't read, and the browser is sent on to an address without the token. Without the cookie every request is refused (`TestTokenIsSwappedForACookieOnce`).
- The page lives in a folder with a random name, and the cookie is tied to that folder. Browsers keep cookies for `127.0.0.1` apart by path and not by port, so this is what stops your browser from handing the cookie to another web server running on the laptop, such as a development server (`TestABrowserGetsThePage`).
- A request that names any other host is refused, which stops a web page elsewhere from reaching the server through a made-up name (`TestWrongHostIsRefused`). Only `GET` is answered (`TestOnlyGetIsAnswered`).
- Every answer the server writes, a refusal too, forbids the page to load or contact anything but the server itself, and tells the browser not to keep a copy (`TestHeaders`). A request too broken to read gets a bare error from Go's own code, with no content.
- Names from your files are put on the page as text, never as markup, so a host named `<script>` is drawn as the word (`TestPageBuildsNoMarkupFromStrings`, `TestHostileNamesInThePicture`).
- The picture is served from memory. Nothing is written to disk (`TestBlocker6NothingIsChanged`).
- The server stops on Ctrl-C, or by itself 10 minutes after it last showed something. Requests that it refused don't keep it running (`TestThePictureStopsWhenIdle`, `TestServeStops`).
- `map` and `demo` start one other program: the one that opens your browser, `open` on macOS and `xdg-open` on Linux, with the address and nothing else (`TestOpener`). No other code may start a program (`TestBlocker5Imports`). With `--no-open` no program is started, and the address is printed for you to open. The address is also printed when no browser could be started.

**A limit on a machine that other people use.** When `credfall` opens the browser, the address with its token is, for a moment, among the arguments of a running program, and on most systems every account on the machine can list those. Another account that asks for the address before your browser does gets the picture, although it can't read your key files. Your browser is then refused, and the page says that the address was used already. On a machine with other accounts, use `--no-open` and open the address yourself: then the token appears only in your terminal. A program running as you can read your key files directly, so the picture tells it nothing new.

## Example of the text result

This is a scan of the same invented home directory. The tests build it, with keys generated on the spot, and `TestScanOfAcme` checks the whole result line for line. Only the key ID and the two fingerprints differ from run to run.

```text
$ credfall
If someone got into this laptop:

  4 credentials  →  at least 12 things they open  →  4 lead further

AWS

  AWS key AKIA…RUVA, profile "ci"
     long-term key in ~/.aws/credentials line 2
     └─ logs in to account 1111…3333 (guessed: worked out from the key ID)
        ├─ can become role Deploy in account 1111…3333 (configured: profile "deploy", ~/.aws/config line 5)
        │  └─ ?  what it opens: unknown offline
        ├─ can become role StagingAdmin in account 4444…6666 (configured: profile "staging", ~/.aws/config line 9)
        │  └─ ?  what it opens: unknown offline
        ├─ can become role LogReader in account 1111…3333 (configured: profile "logs", ~/.aws/config line 13)
        │  └─ ?  what it opens: unknown offline
        └─ ?  what else it opens: unknown offline

GITHUB

  GitHub classic personal token for github.com, user acme-dev
     in ~/.config/gh/hosts.yml line 3
     long-lived
     └─ logs in as GitHub user acme-dev (configured: ~/.config/gh/hosts.yml line 3)
        └─ ?  what it opens: unknown offline

SSH

  SSH key ~/.ssh/build_key
     ssh-rsa, locked with a passphrase, SHA256:apEQZjBb7xgSFzzOTqokC3D8q3U5+2/WRE9PL/pB7eU
     └─ opens build.example.com (alias build) as ci (configured: ~/.ssh/config line 15)

  SSH key ~/.ssh/id_ed25519
     ssh-ed25519, no passphrase, SHA256:7t6w9HsSghd9gLBLOTz6FJhscnQYaEJYDTT3Y98fbLc
     └─ opens bastion.example.com (alias bastion) as ops (configured: ~/.ssh/config line 4)
        ├─ opens db-1.example.com (alias db-1) as ops through bastion.example.com (configured: ~/.ssh/config line 10)
        └─ opens db-2.example.com (alias db-2) as ops through bastion.example.com (configured: ~/.ssh/config line 10)

CUT THIS FIRST
  AWS key AKIA…RUVA, profile "ci". Best cut from what we can see: without it, at least 7 of the 12 things above can't be reached.
  Better: replace it with a sign-in that expires, such as IAM Identity Center (AWS SSO). Then revoke the old key by making it inactive in IAM, which can be undone if something still uses it.

UNKNOWN REACH
  1 key has unknown reach and may matter more than this shows: GitHub classic personal token for github.com, user acme-dev.

Checked: ~/.aws/config, ~/.aws/credentials, ~/.config/gh/hosts.yml, ~/.ssh
Not on this machine: ~/.aws/cli/cache, ~/.aws/login/cache, ~/.aws/sso/cache, ~/.git-credentials, ~/.config/git/credentials, ~/.netrc
No connections were made. No key values are shown or saved.
```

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
- **An expired AWS sign-in with a stored refresh token still counts.** Whoever holds the files may be able to renew it.
- **SSH config** is read the way `ssh` reads it: the first value wins, `IdentityFile` collects, `Host` patterns and `!` negation apply, names are case-sensitive, quotes group words, and `ProxyJump` is followed, up to 16 jump hosts for one server. `Host *` is a default, not a server: a key it names is listed as offered to every host.
- **An `IdentityFile` that names a public key** links the host to the private key, if that key is in a file on the laptop. If it isn't, the host is listed under `Private half held elsewhere`.
- **`known_hosts` never links a key to a server.** It shows where the laptop connected, not which key was used.

## What it never does

Each line but one names the test that checks it. Run them with `go test ./...`.

- **It never prints a value from a field that holds a secret.** `TestBlocker1NoSecretIsEverPrinted` builds a home directory with a unique generated value in every place a secret can sit, including broken files. It runs every command and every form of output, `--json`, `--share` and the picture's page included, then searches everything printed or served for each value, for its base64, hexadecimal, URL-encoded and byte-list forms, and for any eight characters of it in a row. AWS key IDs are shown as `AKIA…RUVA`.
- **A name that is shaped like a secret is hidden.** The same test puts tokens where profile, user and host names belong. This part is a rule of thumb (`TestLooksLikeSecret`): it catches known token prefixes, long hexadecimal strings and long random-looking strings. A password that looks like an ordinary word, typed into a name field, would be shown as a name.
- **It never changes anything.** `TestBlocker6NothingIsChanged` hashes the home directory before and after every command.
- **A scan never runs another program.** `credential_process`, `Match exec` and `ProxyCommand` lines are reported and never run (`TestCredentialProcessIsNeverRun`, `TestMatchBlocks`). The only code that may start a program is the file that opens the browser for `map` and `demo` (`TestBlocker5Imports`).
- **A scan makes no connections.** In CI on Linux, `TestBlocker4ScanMakesNoConnections` builds the program and runs a scan under `strace`, in every form of output. The trace may show no internet socket. The test first opens a socket on purpose, to check that the trace would show one.
- **`map` and `demo` connect to nothing outside this laptop.** They serve the picture on `127.0.0.1`, as described under [How the picture gets to the browser](#how-the-picture-gets-to-the-browser). Only the code that serves the picture may use the network at all (`TestBlocker5Imports`).
- **`demo` reads nothing from the laptop.** `TestDemo` runs it with keys in the home directory and in the environment, and with no home directory at all. What it prints and serves is the same each time.
- **It opens regular files only.** `TestNamedPipeIsNotOpened` checks this with a named pipe. The same check in the code refuses a device or a socket.
- **It needs no administrator rights.** No test checks this one. Run as administrator, it says that this isn't needed and goes on.
- **With `--home`, nothing outside that directory is read or listed**, not even through a link or an `Include` pattern (`TestConfinedScanNeverLooksOutside`, `TestIncludeThroughALinkedFolder`). An empty `--home` is refused, and never falls back to the real home directory.

## What it can't see

The list is a lower bound, not the whole picture.

- Keys held in the macOS Keychain, another OS keychain, a password manager or `ssh-agent`. When `hosts.yml` or an SSH config points to one of these, the scan says so under `Couldn't check` or `Private half held elsewhere`.
- Anything past an `unknown`: what a GitHub token can reach, what an AWS identity or role is allowed to do, and whether a role really accepts the key that the config pairs it with.
- Other clouds and services, browser sessions, and keys in project folders such as `.env` files.
- Servers you reach by typing a host name that isn't in `~/.ssh/config`.
- How many servers a `Host` pattern stands for. A pattern is shown and never counted.
- Whether a jump host takes a password or a key from `ssh-agent`. A server behind a jump host that no key file opens is shown as not counted.
- SSH `Match` blocks other than `Match all`. Their conditions can't be checked without running `ssh`, so they are skipped. A key named only in one is still listed, with a note.
- `GH_ENTERPRISE_TOKEN` and `GITHUB_ENTERPRISE_TOKEN` in the environment, and which profile `AWS_PROFILE` selects.

## Other tools

- [`blastradius`](https://github.com/howardhsieh/blastradius) covers many more services than `credfall` does, can check with each service what a key is allowed to do, and writes SARIF. If you want breadth, start there. `credfall` covers three areas and tries to go further inside them without connecting: AWS role chains, SSO sessions, SSH config with jump hosts, and matching private keys to public halves by content. It also names the one key to get rid of first, and draws the picture.
- [GitGuardian](https://www.gitguardian.com) and its `ggshield` scanner look for secrets in code, commits and files, across hundreds of secret types. That answers "where did I leak a secret?". `credfall` asks a different question: "what do the credentials on this machine open?".

## How to read the text result

The picture and the text show the same result and the same numbers. The text holds more detail.

The line of totals counts **things**: each role, each server and each `?`. A `?` stands for whatever lies behind a door the files don't describe, and counts as one thing, because a working key always opens something. A total with a `?` in it is worded "at least". A thing **leads further** when more things are reached from it: a role with something behind it, or a jump host.

Under each credential is the chain of what it opens. Each step says how it is known:

| Words | Meaning |
|---|---|
| `configured` | A file on this laptop says so, at the line given. Nobody asked AWS or the server. |
| `guessed` | Likely, but no file says so. Two cases: an AWS account number worked out from a key ID, and an SSH key that `ssh` would try only because of its default file name. |
| `at least` | An SSO sign-in opens the accounts and roles your config lists. It may open more. |
| `?` and `unknown offline` | The files don't say. A GitHub token's reach is always unknown offline, and so is what an AWS identity or role may do. |
| `locked with a passphrase` | The key file is encrypted. It still counts, because a passphrase can be guessed or captured. |
| `through` | The server is behind a jump host (`ProxyJump`). It is reached only with a key for the jump host and a key for the server. In a list of jump hosts, each one is reached through those before it. |
| `leads on to …, with …` | This key opens a jump host. The server behind it needs the other key named as well. It is listed here because removing this key cuts the way to it. |
| `Not counted: no usable key file on this laptop is set to open …` | The server is behind a jump host that no key file found here opens, so it isn't in the totals. A key in `ssh-agent`, a password manager or a hardware key may still open it. |
| `Not counted: its jump hosts can't be reached …` | The jump hosts on the way lead through each other. |
| `The way to it goes through a program or a jump host that wasn't followed` | The server has a `ProxyCommand`, a `ProxyJump` the scan couldn't work out, or more than 16 jump hosts. It is counted as if it were reached directly, which may be too much. |
| `what it opens some other way: unknown` | Every server named for this key is behind such a jump host. The key still works, so it counts as one `?`. |
| `any host matching …` and `is offered to every host ssh connects to` | The key is named under a `Host` pattern, `Host *` or `Match all`. Nobody can say how many servers that is, so it is shown and never counted. |
| `may still renew it without the user` | An AWS sign-in has expired, and a refresh token is stored beside it. It still counts. Whether AWS still accepts that token can't be seen offline. |
| `[hidden: shaped like a secret]` | A profile, user or host name looked like a token or key, so it isn't shown. People paste secrets into the wrong field. |
| `(shown above)` | A second way to something already listed under this credential. |
| `and 2 more` | Ten roles or servers are listed under one credential, each with its `?`. The line counts the roles and servers left out. They and their `?` are counted in the totals all the same (`TestPrintAWS`). Servers that can't be reached are listed last, and the line says how many of the rest are those. A `Host` pattern is always listed. |

**`Cut this first`** names the best cut. Each credential is taken away in turn, and the things that can no longer be reached are counted. The credential that protects the most is named, with fixed advice for its kind. The advice says how the old credential ends, never says to delete anything and gives no command (`TestAdviceWording`). There is no score. Ties go to the credential whose links are more certain, then to one with no passphrase, then by name, and the output says when there was a tie. `No single cut` appears instead when every thing is opened by more than one key.

**`Removing this alone doesn't help`** appears under a credential when everything it opens is also opened by other credentials.

**`Unknown reach`** lists the credentials that open nothing the scan can see except a `?`. Any of them may matter more than the best cut. The scan can't tell.

`Not usable` lists keys that can't work: a temporary AWS key with no session token, or one past its stored expiry that nothing stored here can renew. `Couldn't check` lists what the scan found and couldn't read or follow, with the reason. An `IdentityFile` that names a file that isn't there is not listed.

What counts as one thing (`TestPrintWhatCountsAsOneThing`, `TestPrintChains`):

- A role is one thing, however many credentials can become it.
- A server is one thing for each user and port. Two `Host` names for the same server, port and user are one door.
- A private address such as `10.0.0.5`, or a name with no domain, means a different server behind each jump host. So it is one thing for each way of reaching it.
- Each GitHub token has its own `?`, even for the same user, because two tokens of one user can be allowed different things.

A hostile or huge SSH config can't make the scan slow or the result huge: at most 2,000 hosts are read, and at most 16 jump hosts are followed for each (`TestHostileConfigStaysSmall`).

Colour marks the kind of line, and every coloured line says the same in words (`TestPrintColour`):

| Colour | Lines |
|---|---|
| Bold | The first lines and the section names |
| Cyan | Each credential |
| Yellow | A guess, something unknown, or something the scan couldn't check |
| Red | The heading `Cut this first` |
| Faint | What doesn't count: keys that can't work, ignored items, and the list of places checked |

### JSON

`credfall --json` writes the same result as one JSON document: the `nodes` and `edges` of the graph, a `summary` with the totals and what each credential protects, the `best_cut`, and the same lists as the text. Every edge has a `kind` and a `confidence`, and a `source` when a file and line say so. Names are escaped the same way as in the text. `--verbose` changes nothing in it. A line on stderr says that the result is sensitive: it is plain text, and whatever reads it may keep it. The `format` number will go up when a field changes its meaning.

### Sharing a result

`credfall --share` and `credfall map --share` replace every real name before anything is printed or drawn: profiles, roles, sessions, hosts, users, patterns, folders, account numbers, key IDs, key fingerprints, and every file name that isn't a standard one. The same name always gets the same placeholder, so the result keeps its shape, its numbers and its best cut (`TestShareReplacesEveryName`, `TestScanOfAcmeShared`, `TestShareKeepsTheBestCut`).

What stays: standard paths such as `~/.aws/config` and `~/.ssh/id_ed25519`, the host names `github.com`, `gist.github.com`, `api.github.com`, `ssh.github.com`, `uploads.github.com` and `ghcr.io`, line numbers, port numbers, key types and dates. Any other name that ends in `github.com` is replaced: it is often an alias that names an employer or a client. Look at the result before you post it.

## Development

```sh
go test ./...
go test -tags sandbox ./...     # a build that refuses to run without --home
go vet ./...
```

Tests never read a real home directory. Each one builds an invented home in a temporary folder and passes it with `--home`. Every key and token in a test is generated when the test runs, so nothing that looks like a real secret is stored in this repository.

## Licence

Apache-2.0. See [LICENSE](LICENSE).
