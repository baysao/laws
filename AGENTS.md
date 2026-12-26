# laws: project rules

Global rules live in `~/.agents/AGENTS.md`. This file holds only what is specific to this repo.

## Build and test on the build host ONLY, never on the dev box

**On the dev box (this Windows PC), never build, compile or test (owner, 2026-12-26).** No `cargo`, `rustc`,
`clippy`, not even for one crate or a quick check. No local `laws.exe` either: a `.ps1` smoke runs its body on the
build host through `sshq`.

| On the dev box | On the build host (`103.93.92.38`) |
|---|---|
| Edit, search, git, mutagen | Build, compile, every Rust test, the live server a smoke script drives |

1. Edit here, then let mutagen carry the tree: session `laws` mirrors `.` to `103.93.92.38:/app/laws`
   (excludes `target/`, `.git/`, `ui/node_modules/`). Check `mutagen sync list` when the host seems to have old
   files.
2. Check space on the host: `df -h /`. Under 10 GB free: do not build, tell the owner.
3. Run it on the host with `sshq exec`, from `/app/laws`, with `CARGO_TARGET_DIR=/app/laws-target`.
4. Host unreachable or full: stop and tell the owner. Do not fall back to building here.

"On the build host" never means "on production": use a free port for a live server, and stop only the process id
the script started.

## Remote host: sshq + mutagen, never plain ssh

Do not run `ssh`, `scp` or `rsync`. Use `sshq` (alias `103.93.92.38`); load the `sshq` skill first.

- One command: `sshq exec 103.93.92.38 "..."`. A script: `sshq exec 103.93.92.38 --script-file <file> --shell bash`,
  with LF line ends.
- Builds and tests need `--timeout`; the default is 30 s. After a timeout the remote command may still be running,
  so check before you run it again.
- Source travels by mutagen only. `sshq cp` is for logs and receipts.
- In Git Bash, prefix `MSYS_NO_PATHCONV=1` for POSIX-looking paths, and write mutagen URLs as `host:/path`.

## Must-not-break red runs

A red run gets its own `CARGO_TARGET_DIR`. A red build in the shared target overwrites the test binary, and cargo
then runs the defective binary against correct source without relinking. Never plant the defect in the working
tree: use a throwaway worktree and copy the uncommitted `src/` tree into it first.

## Smoke scripts

- They run on the build host through `sshq`, never a local exe.
- Pin `$env:SystemRoot\System32\curl.exe`: with MSYS first on PATH, `curl.exe` rejects Windows paths.
- Send bodies with `curl --data-binary @file`, never `ConvertTo-Json` with `curl -d`.

## Language

No Chinese (Simplified or Traditional) anywhere: replies, code, comments, commit messages, docs, logs, artifacts.
Tool or file output in Chinese: summarize it in English.
