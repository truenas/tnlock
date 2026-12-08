# Instructions for agents

<!-- SPDX-License-Identifier: LGPL-3.0-or-later -->

## No command-line tools from tnlock's own code

The code that ships, under `crates/` (the engine, the library,
`tnlockd` and `tnlockctl`), never runs a command-line tool such as
`zpool` or `zfs` and never parses a tool's printed output.

- When it needs kernel or ZFS state, it uses an in-process interface: a
  system call, an ioctl or a `/proc` file, within the std and `libc`
  rule.
- When no such interface fits, the caller supplies the trigger. For
  example, the service that rolls back a dataset or receives into it
  calls `tnlockctl revoke` once that completes.
- Reject a design from an agent that spawns a tool and parses its text.
  Do not merge it with its costs listed.

Why: a tool's printed output has no stable format, and a property
value containing a newline can forge an event in it. Rereading a pool's
history after lost events can cover all of it, and can hang behind a
suspended pool.

## No file I/O in the library

The library (crates/direct, and the engine code it runs in a server's
process) does no I/O on the files the servers serve: no stat, open,
read, write or fcntl lock of a path such as `/mnt/tank/foo` (SPEC
S1.7). The caller passes what tnlock needs, such as the file id. Work
that needs the filesystem goes in tnlockd, or stays in the server.

Why: I/O hidden in a library call blocks the server's thread on a slow
or hung filesystem, and repeats what the server already did. An fcntl
lock is worse: any close of the file in that process drops all of its
locks, so a lock the server doesn't know about breaks under it.

## Runs on amd64 and arm64

tnlock must run on arm64 as well as amd64. Order memory by the Rust
memory model, not by what x86 happens to do. A word that live processes
share outside a lock is a Release store read by an Acquire load. A dead
holder releases nothing, so a peer reads what it left only after the
liveness check that found the death, and after an Acquire fence. Don't
assume 4 KiB pages or a signed `char`.

Why: TrueNAS runs on both. x86 keeps plain stores in order, so code
that leans on it passes every test on amd64 and fails on arm64, where
a peer can see a flag before the data it guards.

## The protocol texts decide

MS-SMB2, MS-FSA, RFC 8881 and RFC 7862 outweigh SPEC.md and the
architecture documents. When tnlock's behaviour differs from them, fix
SPEC.md and the code. Don't write a document that explains the
difference away or argues it is acceptable. If a difference must stay
for now, list it in docs/GAPS.md in one or two lines, with the section
it breaks.

Why: a deviation that is documented instead of fixed still breaks
clients, and the explanation makes it look settled.

## Comments and documents

Write like a person explaining the code to a colleague.

- Write few comments. Write a comment only for complex logic or a
  decision that is not clear. Most functions need none, or one or two
  lines. A long explanation belongs in a document.
- Use plain words. Use a technical term only when it is the exact name
  of the thing, such as a stripe lock or an oplock.
- Keep each thought in one complete sentence rather than breaking it
  into short sentences or fragments.
- Do not glue separate thoughts into one sentence with commas, colons
  or semicolons.
- Leave out asides and clauses that the reader does not need, and
  filler such as "note that", "it is important to" or a sentence that
  repeats the one before.
- Don't shorten a word to a letter. Write "read and handle caching",
  not RH, and "shares delete", not D.
- Do not repeat what the code says. A comment says why the code is
  right or what would break without it. It does not narrate the code's
  steps or explain the language.
- A `// SAFETY:` comment gives only the reason that the block is sound.
- Do not name a consumer of the library. Name its role instead, such as
  an SMB server.
- When code follows a protocol text (MS-SMB2, MS-FSA, RFC 8881, RFC
  7862), cite the section and say briefly what it requires, for
  example `// MS-SMB2 3.3.5.9.11: a granted lease's epoch goes up by
  one.` Cite a SPEC.md rule by its number (`S4.4`). Cite only what you
  have read.
- Name a test after the behaviour it checks, not after a SPEC section or
  a review id. Its comment may cite the section.
- Leave out history and figures from a single run. Describe the code as
  it is, not how it got there. Write no dates, no earlier designs and
  nothing that "used to", "was changed" or "no longer" does something.
  Git log keeps the history.
- Write no path on this machine, no other checkout and no earlier
  implementation into a file or a commit message. Cite the protocol
  texts and this repository's files.
- Wrap code and comments at 100 columns and Markdown at 80.

Why: long chains of clauses, dense jargon, history and comments that
restate the code are slow to read. They hide the one fact that matters.

## The rest

`CONTRIBUTING.md` has the rules for code, tests and commits. Follow
them too.
