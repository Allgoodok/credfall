# Reporting a problem

`credfall` reads credentials, so a bug in it can matter more than a bug in most tools. If you find one, please report it privately.

## How to report

Use **Security → Report a vulnerability** on this repository's GitHub page. That opens a private report that only the maintainer can read.

Please don't open a public issue for anything in the list below.

## What counts

- Any way to make `credfall` print, log, save or send the value of a secret.
- Any connection it makes during a scan.
- Any file it reads or lists outside the directory given with `--home`.
- Any file it changes, or any other program it runs.
- A crafted file that makes it crash, hang or use unbounded memory.

A credential that `credfall` fails to find is a normal bug. Open a public issue for that.

## What to include

- The command you ran and the version (`credfall version`).
- The smallest file or setup that shows the problem.

**Never send a real secret.** Replace every key, token and password with a made-up value of the same shape before you send anything.

## Versions

There is no release yet. Reports are checked against the newest commit on `main`.
