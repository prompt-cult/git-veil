# git-veil design specification

This document is the specification of git-veil's mechanisms: what the code
actually enforces, stated precisely enough to be re-verified. It is distinct
from the README (an overview) and the tutorials under `docs/` (how-to guides);
when prose elsewhere disagrees with this document or with the code, this
document should be corrected first, then the prose. Each claim names the
enforcing function; the named function, not any line number, is the contract.

Mechanisms are explained using algorithms in a modified I/O automaton
notation, after Algorithm 1 of Michael et al 2017, "Recovering Shared Objects
without Stable Storage" (extended version): numbered lines; `upon` handlers for
command invocations; `function` blocks for helpers; `guards` that refuse; state
sections annotated with the invariant each variable carries. The algorithms
render here in LaTeX math blocks and on the project GitHub Pages site. Where a
Lean specification exists, its definitions and theorems are linked below;
the diagrams and prose explain the surrounding mechanism.

## Terminology: crypto terms in the core, ageisms at the boundary

git-veil's core and code speak RFC-standard cryptography only. The
vocabulary the `age` tool uses for these values is called **ageisms**. They
appear only at the
user surface, and only where the documentation advises the operator how to
do something in `age` (run an `age` command, interoperate with `age`/`rage`
tooling). Where both vocabularies must span, the form is the crypto term
followed by the ageism in brackets: "X25519 private key (`age` identity)".

In the following, `age` refers to the open source `age` encryption tooling,
which may be installed separately to securely create and maintain
cryptographic keys outside of the git repo; the `git-veil` software uses the
Rust `rage` library to work with the keys.

| Crypto term (git-veil core and code) | ageism (`age` vocabulary) |
|--------------------------------------|-----------------------------------|
| X25519 public key - bech32-encoded per the `age` spec encoding, an `age1xxxx` string; X25519 per RFC 7748 | recipient |
| X25519 private key - bech32-encoded per the `age` spec encoding (`AGE-SECRET-KEY-1...`) | identity, identity file |
| principal - the keyring label (a collaborator's email) | - (`age` has no word for it) |
| Ed25519 verifying key - the public half of the keyring signing key | - (already standard vocabulary) |
| Ed25519 signing key - the private seed | - (already standard vocabulary) |

The law:

1. **Core and code** (src/, internals, comments, error messages, commit
   messages) use the crypto column only. An ageism in src/ outside a
   user-surface string literal is a defect; `tests/docs_drift.rs`
   (`test_no_ageisms_in_src_outside_string_literals`) greps for exactly
   that and fails the build.
2. **The user surface** (CLI help text, operator docs) uses the crypto
   column too, EXCEPT where the documentation advises the operator how to
   do something in `age`; only there may the ageism appear, in the bracketed
   spanning form.
3. **This table is the translation reference** for any reader spanning
   both vocabularies; AGENTS.md carries the same law verbatim.
4. **Two boundary tokens are format constants, named here as the
   contract**: the on-disk key store file names `identities.txt` (X25519
   private keys) and `recipients.txt` (X25519 public keys), and the
   upstream `age` crate's type names
   (`age::x25519::Identity`, `age::x25519::Recipient`) appear at the single
   import site in `src/age_crypto.rs`, where they are aliased to
   `X25519PrivateKey` / `X25519PublicKey`.

## Repository identity

Every repository is identified by a `repo_id` derived from its git remote push
URL (`parse_git_remote_url`, `derive_repo_id`, src/repo_identity.rs):

$$
\begin{array}{l}
\textbf{function } \textsc{DeriveRepoId}(pushURL) \\
\quad \textbf{match } pushURL \text{ against } \text{user@host:owner/repo} \lor \text{scheme://[user[:pass]@]host[:port]/owner/repo},\\
\quad\quad scheme \in \{ssh, git, https\} \quad . \text{ no other scheme, no IPv6 literal, no extra path segments} \\
\quad \textbf{if no shape matches then refuse } \text{fixed message, the URL never echoed} \\
\quad \text{strip userinfo} \quad . \text{ credentials never enter the identity, never echoed} \\
\quad \text{discard the port;} \text{ strip a trailing .git and a trailing slash} \\
\quad \textbf{for all } c \in \{host, owner, repo\} \textbf{ do } c \leftarrow \text{lowercase}(c) \quad \textbf{end for} \\
\quad \textbf{guard } @ \notin owner \land @ \notin repo \land @ \notin \text{scp user} \quad . \text{ credential-shaped input is rejected, not laundered} \\
\quad \textbf{return } \langle repo \rangle + \langle owner \rangle @ \langle host \rangle \quad . \text{ e.g. git@github.com:example/demo.git} \to \text{demo+example@github.com} \\
\textbf{end function}
\end{array}
$$

<p align="center">
<strong>Algorithm 1 - DeriveRepoId(pushURL) → repoId</strong>
</p>

`repo-id` prints the derived id. `trust` re-derives it from the live
remote and refuses a provided `repo_id` that does not match the computed one
(`cmd_trust`, src/commands/trust.rs), so a typo cannot pin a key under the
wrong identity.

## The trust record (`trust.json`) and the per-machine pin

`trust.json` lives at `.git-veil/trust.json` and holds one JSON object with
one map (`TrustStore`, src/trust_store.rs):

- `owner_fingerprints`: `{ "<repo_id>": "<owner fingerprint>" }` - the
  fingerprint of the repository's committed owner verifying key
  (`.git-veil/owner.verifying`) under the single derivation (see "Fingerprints": the
  repository id is the label). Every gated command compares it against the
  local pin, pin-file import uses it as the witness, and `export-pin`
  prints it as the human out-of-band token. The schema carries one map.
  A trust.json that holds only `trusted_keys` loads as an empty store and
  every gated command refuses until the owner re-runs `trust`.
The field defaults to absent when missing (a trust.json without the field
parses as an empty store); the file is written pretty-printed and atomically
(`TrustStore::save_to_file`); a missing file reads as an empty store
(`TrustStore::load_from_file`).

Its role is **team visibility, not trust**. It is committed so every
collaborator can see which key the repository claims as its owner, and so a
changed claim is visible in git history. Because it is committed, it is
attacker-writable by anyone with write access to the repository - the docs
are explicit that it is never the anchor.

The actual anchor is the **per-machine pin**: a file at
`<key store>/trust-pins/<sanitized repo_id>` holding the fingerprint the user
chose on *this machine* (`TrustPinStore`, src/trust_store.rs). Pin filenames are
derived deterministically: bytes outside `[A-Za-z0-9._-]` are percent-encoded,
so the name can never escape the pin directory (`TrustPinStore::sanitize_repo_id`).
The pin is written only by the two pin-creation paths below; a
fresh clone has no pin, which is why trust must be re-established per machine.

### The verifying key file lives in .git-veil

The repository's owner verifying key file lives at `.git-veil/owner.verifying`
and is committed. Line 1 is the 64-hex Ed25519 verifying key. Line 2, when
present, is the owner's X25519 public key encoding (imported into the key
store as a convenience during the possession proof). The file is public
material; committing it is safe and required.

Two placement rules bind every command that reads it:

- The command must run at the git repository worktree root, the same root
  the remote-derived repository id is resolved from.
- The `.git-veil/` state directory must exist: `git-veil init` creates it.
  A read of the verifying key without the state directory refuses and says
  to run `git-veil init` first.

A root-level `owner.verifying` is not read; the key is read from
`.git-veil/owner.verifying`. Move a root-level file into place with
`git mv owner.verifying .git-veil/owner.verifying` and commit. The
fingerprint derivation is location-independent, so a pin stays valid
across the move and no machine needs to re-run `trust`.

### Pin creation (possession proof only)

A repository can never supply its own trust anchor: there is no keyfile
argument, no compatibility mode, no feature flag. Exactly two paths create a
pin. Algorithm 2 is the possession proof; Algorithm 3 is the export/import
pair; Algorithm 4 is the reconcile that keeps the committed store honest
after a move.

$$
\begin{array}{l}
\textbf{upon } \textsc{Trust}(\mathit{providedId}) \\
\quad \mathit{derivedId} \leftarrow \textsc{DeriveRepoId}(\text{pushURL(remote)}) \\
\quad \textbf{guard } \mathit{providedId} = \mathit{derivedId} \quad \textbf{else refuse} \ . \ \text{exit 13} \\
\quad \mathit{cand} \leftarrow \text{line 1 of the committed } \texttt{.git-veil/owner.verifying} \quad . \ \text{64-hex Ed25519 verifying key} \\
\quad \textbf{if line 2 of } \texttt{.git-veil/owner.verifying} \text{ starts with the bech32 encoding then import it into } S \\
\quad \textbf{function } \textsc{ProvePossession}(\mathit{cand}) \\
\quad\quad seeds \leftarrow \text{lines of } \texttt{signing-keys.txt} \quad . \ \text{a present-but-garbage line is a parse refusal, exit 62} \\
\quad\quad M \leftarrow \{ s \in seeds : \text{verifying}(s) = \mathit{cand} \} \\
\quad\quad \textbf{if } |M| = 0 \textbf{ then refuse } \ . \ \text{exit 20} \\
\quad\quad \textbf{if } |M| > 1 \textbf{ then refuse on ambiguity} \ . \ \text{exit 70; a degenerate duplicated store} \\
\quad\quad \textbf{return} \ \text{the unique seed} \\
\quad\quad \textbf{end function} \\
\quad \textsc{ProvePossession}(\mathit{cand}) \\
\quad \text{append } \mathit{cand} \text{ to } \texttt{verifying-keys.txt} \\
\quad \mathit{fp} \leftarrow \textsc{Fingerprint}(\mathit{derivedId}, \mathit{cand}) \\
\quad T.\mathit{ownerFingerprints}[\mathit{derivedId}] \leftarrow \mathit{fp} \quad . \ \text{trust.json written BEFORE the pin: a death between the writes fails closed; the owner commits the updated trust.json alongside the verifying key in .git-veil} \\
\quad \textsc{Reconcile}(T) \\
\quad P[\mathit{derivedId}] \leftarrow \mathit{fp} \quad . \ \text{the machine pin, outside the repository} \\
\quad B[\mathit{derivedId}] \leftarrow \bot \quad . \ \text{re-pinning is the recovery ceremony, so the baseline resets with it} \\
\quad \textsc{CodeownersNotice} \quad . \ \text{non-blocking warning or suppression record; never alters an exit code} \\
\textbf{end upon} \\[2mm]
\textbf{function } \textsc{Reconcile}(T) \ . \ \text{issue \#43} \\
\quad live \leftarrow \{ \textsc{DeriveRepoId}(\text{pushURL}(r)) : r \in \text{configured remotes} \} \\
\quad \textbf{for all } id \in \text{keys}(T.\mathit{ownerFingerprints}) \text{ with } id \notin live \textbf{ do} \\
\quad\quad \text{delete } T.\mathit{ownerFingerprints}[id] \,; \text{ print the pruned } id \quad . \ \text{repository ids are public repository facts} \\
\quad \textbf{end for} \\
\textbf{end function}
\end{array}
$$

<p align="center">
<strong>Algorithm 2 - Trust - the possession proof (cmd_trust, src/commands/trust.rs)</strong><br>
<em>Permanent state: T = committed <code>.git-veil/trust.json</code> (ownerFingerprints map); S = the machine key store</em><br>
<em>Machine state: P = per-machine pins; B = freshness baselines</em>
</p>

A repository move or rename leaves the old id in the committed store only
until the next possession proof: Algorithm 2's reconcile prunes every id no
configured remote derives and prints each removal, so a multi-remote
repository keeps exactly one entry per remote.

$$
\begin{array}{l}
\textbf{upon } \textsc{ExportPin}(\mathit{repoId}, out) \\
\quad \text{run Algorithm 2's possession proof} \quad . \ \text{a machine without the matching seed cannot export, exit 20} \\
\quad \textbf{guard } out \notin \text{repository worktree} \quad \textbf{else refuse} \ . \ \text{exit 71; the pin-file must travel out of band} \\
\quad \text{write the two-line pin-file to } out \,; \text{ print } \textsc{Fingerprint}(\mathit{repoId}, \mathit{vk}) \ . \ \text{the human out-of-band token} \\
\textbf{end upon} \\
\textbf{upon } \textsc{ImportPin}(\mathit{path}) \\
\quad \textbf{guard } \mathit{path} \notin \text{repository worktree} \quad \textbf{else refuse} \ . \ \text{exit 71; an attacker must not be able to ship the pin-file in the repo} \\
\quad (\mathit{pinId}, \mathit{pinVK}) \leftarrow \text{parse the pin-file} \\
\quad \mathit{derivedId} \leftarrow \textsc{DeriveRepoId}(\text{pushURL(remote)}) \\
\quad \textbf{check (a): } \mathit{pinId} = \mathit{derivedId} \\
\quad \textbf{check (b): } \mathit{pinVK} = \text{the committed } \texttt{.git-veil/owner.verifying} \\
\quad \textbf{check (c): } \textsc{Fingerprint}(\mathit{pinId}, \mathit{pinVK}) = T.\mathit{ownerFingerprints}[\mathit{derivedId}] \\
\quad\quad . \ \text{an absent metadata field refuses: the owner must refresh it on a seed-holding machine} \\
\quad \textbf{if any check fails then refuse} \ . \ \text{exit 70; one of the two channels is compromised} \\
\quad \text{write the pin and reset the baseline as in Algorithm 2, without the reconcile} \\
\textbf{end upon}
\end{array}
$$

<p align="center">
<strong>Algorithm 3 - ExportPin and ImportPin (cmd_export_pin, cmd_trust_import)</strong><br>
<em>Pin-file format: two lines <code>repo-id: &lt;repo_id&gt;</code> and <code>verifying-key: &lt;64-hex Ed25519 verifying key&gt;</code></em>
</p>

The pin-file is the anchor; the repository's committed key and fingerprint
are the witnesses. Owner fingerprint derivation is fixed and documented
(`owner_key_fingerprint`, src/fingerprint.rs): the single derivation with the
repository id as the label and the canonical lowercase hex of the 32
verifying-key bytes as the public key encoding - never computed over the
seed, only the public half. See "Fingerprints" for the exact construction,
the stock-tool one-liners and the golden vectors.

Pin-files travel out of band, never through the repository. The path
gates in Algorithm 3 (exit 71) exist because an attacker with repo write
access could otherwise commit a bogus pin-file and have the victim import
it, and since without a pin the tool refuses all other operations, the pin
cannot travel through git-veil's own tracked-file mechanism either.
Pin-file integrity rides the transport - the same model as `known_hosts`
provisioning - and the printed owner fingerprint is the token for human
out-of-band verification (read it over the phone and compare with the
committed `owner_fingerprints` value).

Repo renames change the repo_id (it is derived from the remote push
URL), so a new pin is required. When the committed `trust.json` records
trust for a repo_id that differs from the one the current remote derives,
the gated commands refuse with a stated suspicion - Algorithm 4's
rename-suspicion refusals (exit code 10 on the verify path, 70 on the
import path) - naming the recorded and derived repo-ids as the clue and
nothing else. Error text is plain ASCII: no quoting marks, no
parentheses, no path echoes, nothing that trips a log parser or a terminal.
No remedy is printed: handing an operator a one-line fix for a trust-anchor
change is exactly what an attacker staging a repo move wants them to run
without thinking. The operator reads the docs, satisfies themselves the
rename is theirs, and fixes it with Algorithm 2 on a machine holding the
signing key; its reconcile prunes the old id, so the committed store
returns to naming exactly the ids the configured remotes derive.

## The gated-command chain

Algorithm 4 is the **trust-and-freshness gate**. It is separate from the
first-encrypt allowance gate, which asks a different question: "may this
principal encode a plaintext for the first time on this machine?" The
table below is the gate boundary for every CLI entry point. It names the
trust or ownership check that runs before the command does its work;
key-store permission checking is a separate, global gate.

| Command | Algorithm 4 | Allowance | Gate rationale |
| --- | --- | --- | --- |
| `init` | Establishes | No | proves possession of the owner signing key, then writes the pin |
| `trust` | Establishes | No | proves possession of the owner signing key, then writes the pin |
| `export-pin` | No | No | possession proof for exporting the pin; no keyring change |
| `import` | No | No | key-store-only private-key import |
| `export` | No | No | key-store-only public-key export |
| `forget` | No | No | key-store-only private-key removal |
| `add-key` | Yes | No | verifies the ring, then mutates and signs it |
| `remove-key` | Yes | No | verifies the ring, then mutates, signs it and purges its allowance records |
| `add-file` | No | Records | resolves the allowance anchor from the pin, tracks the file and records consent |
| `allow` | No | Records | resolves the allowance anchor from the pin and records first-encrypt consent |
| `remove-file` | No | No | changes the manifest; reads no ciphertext or trust state |
| `list` | No | No | prints the committed manifest; no secrets are revealed |
| `hide` | Yes | Checks and uses | verifies the ring, then applies the first-encrypt allowance to the named set |
| `rotate` | Yes | No | re-encrypts established ciphertexts only |
| `reveal` | Yes | No | decryption needs the verified ring, not encryption consent |
| `export-archive` | Yes | No | writes the decrypted directory archive to an operator-selected path |
| `cat` | Yes | No | decryption needs the verified ring; file paths only |
| `changes` | Yes | No | decryption of the prior ciphertext needs the verified ring |
| `repo-id` | No | No | derives and prints the repository identity |
| `whoami` | No | No | prints the principal it would use |
| `verify-keys` | Yes | No | is the direct verification-only form of Algorithm 4 |
| `list-keys` | Yes | No | verifies before listing, and fails closed on an invalid ring |
| `trust-permissions` | No | No | records the deliberate key-store permission acknowledgment |
| `error-codes` | No | No | prints the public exit-code registry |
| `clean` | No | No | removes repository-side git-veil state after its own confirmation guard |
| `completions` | No | No | prints shell completion data |
| `manpages` | No | No | writes generated documentation artifacts |

$$
\begin{array}{l}
\textbf{upon any gated command} \\
\quad \mathit{repoId} \leftarrow \textsc{DeriveRepoId}(\text{pushURL(remote)}) \,; \ T \leftarrow \text{load } \texttt{.git-veil/trust.json} \\
\quad \textbf{if } \mathit{repoId} \notin \text{keys}(T.\mathit{ownerFingerprints}) \textbf{ then} \\
\quad\quad \textbf{if } T.\mathit{ownerFingerprints} = \emptyset \textbf{ then refuse} \ . \ \text{exit 10: no trust record} \\
\quad\quad \textbf{else refuse} \ . \ \text{exit 10: rename suspicion, naming the recorded and derived ids as the clue} \\
\quad \mathit{claimed} \leftarrow T.\mathit{ownerFingerprints}[\mathit{repoId}] \\
\quad \textbf{guard } \mathit{claimed} \text{ and the pin are not 16-hex values} \quad \textbf{else refuse} \ . \ \text{exit 70; hostile format, nothing rewritten} \\
\quad \mathit{pin} \leftarrow \text{read } P[\mathit{repoId}] \\
\quad \textbf{if } \mathit{pin} = \bot \textbf{ then refuse} \ . \ \text{exit 11, naming } \mathit{repoId} \text{ and the remote it came from} \\
\quad \textbf{guard } \mathit{pin} = \mathit{claimed} \text{ (case-insensitively)} \quad \textbf{else refuse} \ . \ \text{exit 12} \\
\quad \mathit{vk} \leftarrow \text{the key store verifying key } k \text{ with } \textsc{Fingerprint}(\mathit{repoId}, \text{enc}(k)) = \mathit{claimed} \\
\quad \mathit{ring} \leftarrow \text{parse } \texttt{.git-veil/keyring} \quad . \ \text{a three-field entry refuses, exit 62} \\
\quad \textbf{if the keyring carries a signature then verify it over the canonical content with } \mathit{vk} \\
\quad\quad \textbf{else if the keyring has entries then refuse} \ . \ \text{exit 63: an unsigned ring with entries launders trust} \\
\quad \textsc{FreshnessGate}(\mathit{repoId}, \mathit{ring}) \quad . \ \text{Algorithm 5} \\
\quad \textbf{return } (\mathit{repoId}, \mathit{claimed}, \mathit{ring}) \\
\textbf{end upon}
\end{array}
$$

<p align="center">
<strong>Algorithm 4 - VerifyKeyring - run by every gated command</strong>
</p>

Every refusal in Algorithm 4 is a plain ASCII statement that prints no
command line; the remedy is this document, which the operator reads
deliberately. The message policy distinguishes secret material from public
repository facts: plaintext contents, key material and anything derivable
only by decryption are never printed, while facts readable in the committed
tree - tracked paths, committed ciphertext paths, principal labels,
repository identities - may be named, since refusing to name them buys no
security and costs the operator the ability to act.

So an attacker who rewrites `trust.json` - or commits a self-consistent
`.git-veil/owner.verifying`, signed keyring, metadata fingerprint and bogus
pin-file - achieves nothing on a machine that holds the real seed: the proof
fails, and an in-repo pin-file is refused by the path gate. Algorithm 2 writes
trust.json *before* the pin, so a death between the two writes leaves a
mismatch, never a silently accepted changed anchor. Re-pinning over a
different existing fingerprint prints a loud `replacing the pinned
fingerprint ...` notice.

## Fingerprints

Every fingerprint in git-veil is one derivation (`fingerprint_for_public_key`,
src/fingerprint.rs), stated exactly:

$$
FP(label, k) = \text{SHA-256}\big( \text{UTF8}(label) \, \| \, \text{":"} \, \| \, \text{UTF8}(enc(k)) \big)
$$

printed as 64 lowercase hex characters. The label is the principal label
for a keyring principal, or the repository id for the owner key. The
public key encoding $enc(k)$ is the bech32 X25519 public key, an `age1xxxx`
string, or the 64 hex character Ed25519 verifying key. Both inputs are used verbatim -
no trimming, no case folding - so the construction is reproducible outside
the tool.

The derivation is a pure function over public values: no repository, no
key store, no pin, no network. A user on a clean host reproduces the exact
value with stock OS tools:

```sh
printf '%s:%s' 'alice@example.com' "$(age-keygen -y private-key.txt)" | sha256sum
printf '%s:%s' 'demo+example@github.com' "$(head -n 1 .git-veil/owner.verifying)" | sha256sum
```

Use `printf`, never `echo` (echo appends a newline and hashes different
bytes). Exactly one colon separates label and key. The digest is lowercase
hex. `.git-veil/owner.verifying` line 1 is the verifying key; `head -n 1`
selects it
because the file may carry the owner's X25519 public key (`age` recipient)
on line 2.

Golden vectors. These (label, public key encoding, fingerprint)
triples are produced by the one-liners above and asserted against the Rust
implementation (tests/fingerprint.rs) - code equals the stock tools for
every key type. Both toolchains were run by hand over every vector: GNU
coreutils 9.11 `sha256sum`, and uutils coreutils 0.9.0 `uu-sha256sum`, the
latter also cross-checked through `uu-printf`. The first public key is a
real `age-keygen` X25519 public key; the
second is a real openssl-generated Ed25519 verifying key:

| label | public key encoding | fingerprint |
|-------|---------------------|-------------|
| `alice@example.com` | `age1ga9us2r837a445htpvmuvxnygc8mrxglvtzrfwk0kyy7q55r3ypqlt28nk` | `263e683748d60e61ea89a6470e209f697c5ec23452e8bc8f222e2aff48e0d36b` |
| `demo+example@github.com` | `92cf641b35021f2c38fa5016fe9c413d4a399bfdc67c6832b4f9fdd019ccebdb` | `b7480ed036c6ab15e0446b8caa694faeb2983959bb49e7920a94d14b6bb773d1` |

`git-veil fingerprint <LABEL> <PUBLIC_KEY>` prints the value and nothing
else.

Where fingerprints are used:

- the per-machine pin and the committed `owner_fingerprints` record carry
  the owner key fingerprint - the derivation with the repository id as
  the label (`owner_key_fingerprint`), the human out-of-band token
  (`export-pin` prints it) and the pin-file import witness;
- `list-keys` prints the binding fingerprint of each keyring principal -
  the derivation with the principal label - computed at print time; the
  keyring stores only the principal and the public key (format v2), never
  a fingerprint;
- key selection in `export`, `import`, `forget` and `--signing-key` is
  by public key string only; there is no fingerprint-as-identifier mode.

**16 hex character fingerprints are refused.** A pin or committed trust
record in the 16 hex character fingerprint format is refused by every
gated command with exit code 70, in a message naming the derivation
change; nothing is rewritten silently. The recovery is re-establishing
the pin as described in "Pin creation".

## Keyring format and freshness (rollback refusal)

The keyring file is an armored block:

```
-----BEGIN GIT-VEIL KEYRING-----
version:<n>
<email>:<X25519-public-key>
...
-----END GIT-VEIL KEYRING-----
-----BEGIN GIT-VEIL SIGNATURE-----
<base64 Ed25519 signature over everything above, markers included>
```

Keyring format v2: exactly two fields per entry - the
principal (email) and the bech32 X25519 public key - with the signature
over the pair.
Fingerprints are computed on demand (see "Fingerprints") and never stored;
a three-field entry carrying a stored fingerprint is a parse refusal
(exit code 62), never silently converted.

The `version:` line (Keyring, src/keyring.rs) is a **monotonic counter
carried inside the signed payload**: the signature covers it, so a version
number cannot be forged without the owner key. `add-key` and `remove-key`
write `current + 1` (current = the keyring's own version, 0 when absent) -
the counter needs no state outside the keyring it is serialised into, and no
clock, so there is no drift to reason about.

The signature alone proves "the owner signed this at some point", not "this
is current": a plain `git revert` of a remove-key commit restores an old,
still-validly-signed keyring, silently returning a revoked collaborator to
the keyring. The defence is a per-machine **freshness baseline** - the
highest keyring version this machine has ever accepted for this repo id,
with the SHA-256 digest of the accepted signed content, stored outside the
repository next to the pin
(`<key store>/trust-pins/<sanitized repo id>.ring-version`,
TrustPinStore, src/trust_store.rs):

**Freshness decision (Algorithm 5).** The Lean specification is
[`designFreshnessGate`](https://github.com/prompt-cult/git-veil/blob/main/formal/GitVeil/SecurityModel.lean)
and the post-fix implementation model and proofs are in
[`V018.lean`](https://github.com/prompt-cult/git-veil/blob/main/formal/GitVeil/V018.lean).
The theorem `v18_freshness_matches_design_on_gated_rings` states that the
modeled implementation agrees with the design after the signature gate. The
Rust implementation is `freshness_verdict` in `src/gates.rs`, called from
`src/commands/verify_keys.rs`. The Lean and Rust definitions are maintained
separately: the proofs do not mechanically establish that the Rust function
or its inputs match the Lean model.

The decision covers acceptance or refusal; updating the machine-local baseline
is a separate action in the command implementation. An accepted signed ring
updates the baseline; an unsigned empty ring accepted at fresh initialization
does not record one. A versionless ring counts as version zero.

The fork rule exists because two curating machines that do not
pull in between would otherwise produce two differently-populated
version-N keyrings, and the second would silently replace the first; a
legitimate bump to a higher version is accepted and advances both version
and digest. A baseline without a digest is upgraded in place on the next
accepted signed ring. A fresh clone has
no baseline: the first gated command records the current signed keyring's
version - the same trust-on-first-use posture as the pin itself. The
baseline is machine-local state in the key store, which is exactly where it
must live: anything committed to the repo would be attacker-writable and
the refusal would be void.

**Recovery.** A legitimate rollback (the owner really does want an older
keyring state) is the same ceremony as a legitimate anchor change: re-run
Algorithm 2, which clears the freshness baseline along with re-pinning the
key. A keyring without a version is accepted until the next
`add-key`/`remove-key` gives it a version; from then on its rollback is
refused.

## Key discovery and selection

git-veil **never generates key material**. A key the tool created is a key the
user never backed up; the tool's job on a missing key is to say so, teach the
creation recipe, and exit with a documented code - not to silently manufacture
credentials (`src/key_discovery.rs`).

$$
\begin{array}{l}
\textbf{function } \textsc{DiscoverSigningKey} \\
\quad keys \leftarrow \text{load signing keys} \quad . \ \text{a garbage line is a parse refusal, exit 62, never silently no keys} \\
\quad \textbf{if } keys = \emptyset \textbf{ then refuse} \ . \ \text{exit 20 with the create-and-back-up recipe} \\
\quad \textbf{if } \mathit{explicitVK} \ne \bot \textbf{ then} \\
\quad\quad M \leftarrow \{ k \in keys : \text{hex}(\text{verifying}(k)) = \mathit{explicitVK} \} \quad . \ \text{the ONLY explicit form: the full 64-hex verifying key} \\
\quad\quad . \ \text{the 1-based index and the 64-hex seed forms are parse errors; a 16-hex fingerprint form is not a selection form} \\
\quad\quad \textbf{if } |M| = 0 \textbf{ then refuse} \ . \ \text{exit 20} \,; \ \textbf{if } |M| > 1 \textbf{ then refuse} \ . \ \text{exit 70} \\
\quad\quad \textbf{return } \text{the unique } k \in M \\
\quad M \leftarrow \{ k \in keys : \textsc{Fingerprint}(\mathit{repoId}, \text{enc}(\text{verifying}(k))) = \mathit{claimed} \} \\
\quad \textbf{if } M = \emptyset \textbf{ then refuse} \ . \ \text{exit 20 with the recipe} \\
\quad \textbf{return } \text{the unique match} \quad . \ \text{the pin, not list order, selects the key; deterministic, no menu} \\
\textbf{end function}
\end{array}
$$

<p align="center">
<strong>Algorithm 6 - DiscoverSigningKey(S, repoId, claimed, explicitVK) - used by add-key and remove-key</strong><br>
<em>S = the key store; <code>signing-keys.txt</code> holds one 64-hex seed per line, <code>#</code> comments and blank lines skipped</em>
</p>

**X25519 private keys** (`discover_x25519_private_key`): decrypting commands
resolve their keyring entry by principal, then look up the matching X25519
private key in `<key store>/identities.txt`. No matching private key → exit
code 21 after printing the `age-keygen`/`rage-keygen` creation recipe for
the private key (an `age` identity), the `git-veil import` step, and the backup
instruction. A user whose principal is not in the signed keyring at all
fails earlier, with exit code 22.

## Key store permissions

The key store is checked at load time the way gpg checks `~/.gnupg`
(`src/permissions.rs`, Unix only):

$$
\begin{array}{l}
\textbf{function } \textsc{PermissionsGate} \\
\quad findings \leftarrow \{ S \} \cup \{ \texttt{identities.txt}, \texttt{signing-keys.txt} \} \text{ filtered to paths with group or world bits} \\
\quad \textbf{for all } f \in findings \textbf{ do} \\
\quad\quad \textbf{if } (f, mode(f)) \in A \textbf{ then continue} \quad . \ \text{exact (path, mode) pairs; any later change fails again} \\
\quad\quad \textbf{refuse} \ . \ \text{exit 30, listing each path with its observed mode and the fix} \\
\quad \textbf{end for} \\
\textbf{end function}
\end{array}
$$

<p align="center">
<strong>Algorithm 7 - PermissionsGate(S) - runs once in main, before any key material is read</strong><br>
<em>Permanent state: A = acknowledged findings, <code>permissions-ack.json</code> (mode 0600)</em>
</p>

git-veil **never chmods a file it did not create**. The acknowledgment
model follows git's dubious-ownership pattern:
`git-veil trust-permissions` records the current findings as exact
`(path, mode)` pairs in `<key store>/permissions-ack.json` (created mode
0600 via `write_atomic_mode`); a later check passes only if every finding
matches an acknowledged pair exactly - permissions that later change to
anything else fail again. The check is bypassed entirely by the global
`--dangerously-skip-permissions-check` flag. The `GIT_VEIL_SKIP_PERMISSIONS`
environment variable is honored only when, after trimming leading and
trailing whitespace and ignoring case, it equals `1`, `true`, or `yes`;
all other values are ignored.

Files git-veil itself creates that hold private key material -
`identities.txt` (via `import` and `import_x25519_private_key_to_store`) and the
acknowledgment file - are created mode 0600 at write time
(`write_atomic_mode`, src/fs_atomic.rs), independent of the process umask.
Repo working-tree files (revealed plaintext, `.secret` ciphertext) are
deliberately not permission-policed: they are ordinary repository content.

## Crash safety and durability

**Atomic writes.** Every durable state file goes through `write_atomic`
(src/fs_atomic.rs): write to a temp file `<name>.tmp-<pid>` in the same
directory (same volume, so the rename can never degrade into a copy), fsync the
file, rename it over the target, then best-effort fsync the parent directory
(directory-fsync errors are ignored - not portable). On any failure the temp
file is removed and the target is untouched. The target is therefore always
either the old content or the new content, never a mix. `write_atomic_mode` is
the same sequence with an explicit creation mode for private key material.
Covered writes: the keyring (`cmd_init`, `cmd_add_key`, `cmd_remove_key`),
tracked.json (`TrackedFiles::save`), trust.json and pins (`TrustStore`,
`TrustPinStore`), the private-key/public-key/verifying-key stores
(`cmd_import`, `import_x25519_private_key_to_store`,
`import_x25519_public_key_to_store`, `cmd_trust`), ciphertext (`cmd_hide`),
restored plaintext (`cmd_reveal`), export output (`cmd_export`),
`.gitignore` (`ensure_gitignored`), the `forget` rewrite (`cmd_forget`), and the permissions acknowledgment
(`cmd_trust_permissions`). Key-store appends are implemented as read-existing
plus `write_atomic` of the whole accumulated content - an accepted O(n) trade
so a torn private-key store (which would brick all decryption) is impossible.

$$
\begin{array}{l}
\textbf{phase 1 (in memory): } \text{read and validate every target;} \text{ compute all outputs} \\
\quad \text{any failure aborts with nothing changed on disk} \\
\textbf{phase 2 (commit): } \text{write each output atomically;} \text{ a part-way failure is reported with written/total counts, exit non-zero} \\
\textbf{phase 3 (hide): } \text{shred each plaintext after every ciphertext is durably on disk;} \text{ failure is an error} \\
\quad \texttt{--keep-plaintext} \text{ or } \texttt{GIT\_VEIL\_KEEP\_PLAINTEXT} \text{ opts out} \\
\textbf{invariant: at worst both copies exist, never neither}
\end{array}
$$

<p align="center">
<strong>Algorithm 8 - Hide write and plaintext shredding discipline</strong>
</p>

**Plaintext lifecycle.** Best-effort shredding by default is a deliberate
posture: the plaintext's only protection in the worktree is a `.gitignore`
line, so the normal loop is `reveal` → edit → `hide`, with the plaintext
existing only while it is being edited. `hide` overwrites file contents,
renames the path, truncates it, and unlinks it only after all ciphertexts
are durably written. `--keep-plaintext` and the truthy values `1`, `true`,
or `yes` for `GIT_VEIL_KEEP_PLAINTEXT` skip that sequence for one invocation.
If shredding fails, `hide` returns an error and never falls back to plain
unlinking. This is best-effort: SSD wear levelling and TRIM, APFS and other
copy-on-write filesystems, snapshots, backups, and storage controller caches
can retain earlier blocks. It does not promise physical erasure. Consequences:

- **The working set.** `hide` and `reveal` require named paths: they act
  on exactly the named tracked files (an unknown or untracked name
  refuses, exit 71). There is no bare whole-manifest form. The one
  whole-manifest pass is the ring-change ceremony's `rotate` (see "The
  ring-change ceremony"). Hide
  resolves names the way `add-file` does, so a named plaintext must exist when
  you name it; reveal resolves with the lexical strip, so a name need not
  exist on disk. The allowance gate and the code-41 warning apply to the
  named set.
- **Plaintext destinations.** Tracked paths stay inside the repository; hide
  and reveal do not accept a separate external plaintext location. For a
  one-shot consumer, `cat` writes the decrypted bytes to stdout. When a local
  copy must remain after encryption, `--keep-plaintext` is the per-invocation
  opt-out.
- **Naming a hidden file.** A plaintext that hide removed does not
  exist, so naming it refuses at resolution (File not found). The loop
  is `reveal` (restores the plaintexts you name) → edit → `hide`. There
  is no skip-and-report on the named path: the file must exist to be
  named.
- The allowance gate (exit 72) and the code-41 plaintext-leak warning only
  apply to paths that have a plaintext to encrypt; a path with no plaintext
  has nothing to exfiltrate and nothing to warn about.

**Crash windows that remain.** Death between a phase-2 write and the start
of shredding leaves both copies on disk. Death during overwriting can leave
a partially overwritten plaintext path. The ciphertext is already durable;
the next command can re-run `hide` while that path remains. This is a
redundancy window, not a data-loss window, and the plaintext is gitignored.
The next command resolves it: re-running `hide`
re-encrypts the still-present plaintexts to the current keyring and atomically
overwrites the ciphertexts. Death during `trust` between the trust.json write
and the pin write fails closed on the next gated command (Algorithm 2's
ordering invariant).

## Ignore safety

Ciphertext lives beside its plaintext as `<name>.secret` and is meant to be
committed; plaintext is meant to be gitignored. The gates below run inside
Algorithm 9 (`src/commands/add_file.rs`, `src/commands/hide.rs`,
`src/allowance.rs`):

1. **Add-time gitignore gate** (`ensure_gitignored`): like git-secret, `add-file`
   runs `git check-ignore` on the plaintext path and appends it to
   `.gitignore` when not already ignored. A missing `.gitignore` is the
   only empty baseline; read errors refuse. Updates are atomic, and
   git-veil commands share an advisory lock so concurrent updates cannot
   replace each other and lose rules.
2. **Ciphertext-ignored refusal**: a `.secret` path can be silently swallowed
   by an unrelated broad rule (e.g. a parent directory like `.tmp/` in
   `.gitignore`) - `add-file` would succeed and the ciphertext would never reach
   the repository. `add-file` therefore warns (exit stays 0) when the future
   `.secret` path is git-ignored, and `hide` **refuses outright** with exit
   code 40 before encrypting anything, listing every offending path.
3. **Plaintext-leak warning**: if a tracked plaintext exists on disk but is
   not gitignored (typically after a rename or a `.gitignore` edit), `hide`
   prints a warning citing exit code 41 and proceeds - the condition is a
   risk, not a tool failure. The tutorials show an optional pre-commit hook
   that turns it into a hard stop.
4. **Reveal-side tracked-plaintext refusal**: the inverse case is not a
   warning but a hard refusal in the decryption-write commands. A plaintext
   that is tracked in git is ordinary repository content, not a secret
   (git-veil plaintexts are gitignored by construction; a tracked plaintext
   is exactly the state the code-41 warning flags). If `reveal`
   refused nothing there, a repo writer could nominate a source file - say
    `ci/deploy.sh` - in the unsigned `tracked.json` and commit a payload
    ciphertext encrypted to the ring's public keys (no signing key
    needed, the keyring is untouched); the victim's `reveal` would overwrite
   the source file and the CI would execute it. `reveal`
   therefore refuses with exit code 43 (PlaintextTracked) when the target
   plaintext path is tracked in the git index, naming the path and the
   `git rm --cached` remedy. `cat` is not gated: it never writes. The gate
   is `ensure_not_tracked_in_git` (src/commands/reveal.rs) over
   `is_tracked_in_git` (src/commands/add_file.rs), whose index match is
   case-insensitive as a fallback: on the macOS and Windows default
   filesystems a case-variant spelling (`BUILD.SH` vs `Build.sh`) resolves
   to the same file, so an exact-match miss must still refuse when any
   case-variant of the path is in the index. On case-sensitive filesystems
   the fallback can in principle false-positive two genuinely distinct
   case-variant files - for a secrets tool refusing beats overwriting.

## Orphaned ciphertext (a committed `.secret` that is not tracked)

`hide` re-encrypts only tracked paths. That makes the tracked manifest the
de-facto revocation boundary: if a path is removed from `tracked.json`, the
old ciphertext is never re-encrypted, so after a `remove-key` rotation the
stale `.secret` stays decryptable by the removed collaborator - silently,
because no scoped `hide` runs the orphan gate; only the ring-change pass
does. Since
`tracked.json` is committed and unsigned repo content, any repo writer can
cause the manifest deletion in the first place.

Two mitigations close the hole:

1. **`remove-file` deletes the sibling ciphertext by default.** Untracking a file
   deletes `<name>.secret` from the working tree in the same step
   (`--keep-ciphertext` leaves the ciphertext in place). The
   ciphertext is committed content, so deletion is recoverable from git
   history; the honest way to keep an untracked ciphertext around is the
   explicit `--keep-ciphertext` flag, not a default.
2. **The orphan gate travels with the ring-change pass.** Every `hide`
   names its files, and a named file is tracked by construction, so a
   scoped hide can never rotate into its own orphan and no orphan refusal
   runs on it. The gate lives on `rotate`, the ring-change ceremony (see
   "The ring-change ceremony"): it enumerates ciphertext paths committed
   to the git index and refuses (exit 42) when any of them does not
   correspond to a tracked path, naming each one. The index is read
   verbatim (`git -c core.quotePath=false ls-files -z`) so unicode/space
   names map back to their tracked paths; a committed file named exactly
   `.secret` (no plaintext stem - it cannot correspond to any tracked
   path) is warned about and ignored rather than fatal, so one junk file
   cannot brick the pass.

Scope, stated honestly: the gate reads the git **index**, so it catches
committed (staged) ciphertexts - the exfiltration channel. An uncommitted
on-disk `.secret` left behind by `remove-file --keep-ciphertext` is not detected
until staged; a blind `git add -A` could sweep it into a commit. This is the
same risk class as the code-41 plaintext-leak warning and is documented as
such, not hidden.

## The ring-change ceremony

After `add-key` or `remove-key` re-signs the keyring, every tracked
`.secret` still holds ciphertext encrypted to the previous ring. The door
that delivers the pass is `git-veil rotate`: the one command that turns a
ring change into ciphertext, and the only whole-manifest pass.

- **The stamp.** `add-key` and `remove-key` write a ring-change stamp
  into the key store after they write the re-signed keyring. The stamp
  lives at `<key store>/ring-pass/<sanitized repo id>` and holds the
  keyring version they signed and the SHA-256 digest of that signed
  content (`RingPassStore`, src/trust_store.rs). It is machine-local and
  outside the repository, so no committed file can forge or clear it.
- **The gate.** `rotate` verifies that the committed keyring's version
  and content digest match the stamp: the ring changed on this machine
  and no pass has consumed the change yet. Without a due stamp, or with
  a committed keyring that no longer matches one, `rotate` refuses with
  exit code 70 and names the repository id. A scoped `hide` never
  consults or consumes the stamp.
- **The pass.** `rotate` decrypts each tracked ciphertext in memory and
  re-encrypts it to the current ring, two-phase and all-or-nothing
  (Algorithm 8). The ciphertext is the input: plaintexts are never read,
  written, deleted or compared, so a stale on-disk plaintext cannot
  enter the data path and no reveal step exists in the ceremony.
  Rotation writes worktree files; it does not update the Git index.
  Before any write, a tracked path whose indexed ciphertext is absent
  from the worktree refuses with exit code 70: an index-only copy would
  otherwise stay on the old ring while the pass claimed completion.
  The orphan gate runs over the whole git index before anything is
  re-encrypted, refusing any committed ciphertext whose path is no
  longer tracked (exit 42). A tracked path with neither an indexed nor
  an on-disk ciphertext has nothing to re-encrypt and is skipped with
  a note. When the pass completes, the stamp is cleared: one pass per
  ring change.
- **The notice.** `add-key` and `remove-key` print one plain line when
  they stamp: `note: the keyring has changed. To re-encrypt to the
  updated keyring, run the rotate command.` The line states the fact and
  names the follow-up command.
- **reveal needs no ceremony.** An old ciphertext decrypts against the
  ring entry it was written to, so decryption keeps working while a pass
  is pending. The new ring matters only for encryption, which makes the
  ceremony a rotate-side concern.

## Allowance (first-encrypt consent, keyed to pin and principal)

`tracked.json` is committed and unsigned: any repo writer can add a path to
it. The victim's next `hide` would then encrypt a file the victim never
added - typically a gitignored secret - to every keyring member, including
the attacker's, and the ciphertext is committed in the ordinary flow. The
plaintext being gitignored suppresses even the code-41 warning, so the
exfiltration would be silent. The manifest cannot distinguish "the user
intends to track this" from "an attacker nominated it": the manifest IS the
attack surface. Consent is therefore bound to the user's own action on
their own machine, recorded in the key store and keyed to the trust pin and
the principal:

- **The verb is `allow`.** `git-veil allow <path>` resolves the path
  exactly like `add-file` (canonicalise, must exist, stored repo-relative) and
  records it in the allowance store. The principal comes from git config
  user.email.
- **`add-file` implies `allow`.** The manifest nomination is the user's standing
  instruction: one deliberate act writes the public repository fact and the
  private consent together. A path the user added on this machine never
  needs a second step.
- **Keyed to (pin, principal), not manifest state.** The store is
  `<key store>/allowances/<sanitized repo id>/<record key>`, one
  repo-relative path per line with `/` separators on every platform
  (`AllowanceStore`, src/allowance.rs). Lookups accept either separator
  spelling on Windows, including records written by older versions. The
  record key is SHA-256 over the lowercase pin fingerprint, one colon, and
  the principal, printed as 64 lowercase hex characters
  (`allowance_record_key`). It is a record key that names a consent file,
  not a key fingerprint, and is deliberately outside the single
  fingerprint derivation. The record survives every manifest change:
  once per clone per person per path, manifest churn never invalidates it.
- **Re-encryption of an established ciphertext needs no allowance.** A
  tracked path whose `<name>.secret` is committed to the git index is
  established: any machine holding the pin re-encrypts it, which is what
  keeps rotation working on a fresh clone. The gate exists solely for
  first-encrypt.
- **`remove-key` purges the removed principal's records** in the key
  store of the machine running it - that store holds only this machine's
  records, which is the honest scope. A revoked collaborator leaves no
  ambient consent behind.

Algorithm 9 states what `hide` demands before it encrypts anything. There
is no history check and no cache: the git index either carries the
ciphertext path or it does not.

$$
\begin{array}{l}
\textbf{upon } \textsc{Hide} \\
\quad \textsc{VerifyKeyring} \quad . \ \text{Algorithm 4; yields } \mathit{repoId} \text{ and the pin fingerprint} \\
\quad W \leftarrow \text{the named paths, resolved; a name outside } tracked \text{ refuses, exit 71} \\
\quad index \leftarrow \text{ciphertext paths in the git index} \quad . \ \text{read verbatim, core.quotePath=false, -z} \\
\quad established \leftarrow \{ \text{plaintext}(c) : c \in index, \text{plaintext}(c) \in tracked \} \quad . \ \text{a committed file named exactly .secret is warned and skipped} \\
\quad \textbf{for all } p \in W \text{ with } \text{plaintext}(p) \text{ on disk, } p \notin established, \ p \notin A[\mathit{repoId}] \text{ keyed by } (\mathit{pin}, \mathit{principal}) \textbf{ then refuse} \\
\quad\quad . \ \text{exit 72, naming the paths; the remedy is this document} \\
\quad \text{gates 40 and 41 over } W \text{: refuse git-ignored future ciphertext paths (exit 40); warn on non-gitignored tracked plaintexts (exit stays 0)} \\
\quad \text{encrypt phase 1 to the full ring in memory, then commit per Algorithm 8} \\
\textbf{end upon}
\end{array}
$$

<p align="center">
<strong>Algorithm 9 - Hide - the gate sequence before any encryption (cmd_hide)</strong><br>
<em>Machine state: A[repoId] = the allowance records in the key store, one file per (pin, principal) pair; S[repoId] = the ring-change stamp in the key store; W = the working set: exactly the named files; there is no bare <code>hide</code></em>
</p>

The exit-72 refusal names the offending tracked paths. They are public
repository facts, read in the committed `tracked.json`, so naming them
buys no attacker anything and gives the operator the ability to act (the
issue #42 message policy). The refusal is plain ASCII and prints no
command line: the remedy is this document, read deliberately.

Residual, stated honestly. A ring-member repo writer can attempt the
two-commit ambush: commit a dummy `<name>.secret` alongside the
nomination. The index then carries the ciphertext path, step 6 reads the
path as established, and the victim's next `hide` encrypts the real
plaintext to the ring. The gate does not stop the ambush: a patient
attacker commits the dummy before the nomination and passes it. The gate
is the strongest position available without signing-key ceremony, which
would add nothing: the attacker is inside the circle and can sign
whatever more we require. The gate refuses every path the user
did not allow on this machine, and the refusal names the path. With
file-scoped hide the surface collapses further: `hide` covers exactly the
files it names, so the ambush fires only when the victim hides at that
exact path, and a scoped refusal names that exact path.

Stated honestly, the remaining trade-offs: the allowance store is
machine-local, so an owner who re-encrypts from a machine whose key store was
restored must re-run `allow` for any path without an established
ciphertext; and a malicious collaborator can still make `hide` refuse
(availability) by nominating junk paths - that is fail-closed by design,
the same posture as the code-40 gate, and each refusal names the offending
paths.

## CODEOWNERS coverage for the trust-critical paths (suggested, never required)

CODEOWNERS is a platform feature, not a git feature: plain git ignores the
file. Where the platform enforces it (with branch protection), a
write-access attacker's rekey of the trust anchor becomes a review-gated
change instead of a silent push. The tool suggests and warns when `--tips`
is requested; it never requires CODEOWNERS, and it works unchanged on
plain-git hosting. On platforms with
no CODEOWNERS support the file simply sits there ignored, which is
harmless.

- **Locations, in platform precedence order**: the hosting platform is
  read from the `origin` remote push URL. GitHub checks
  `.github/CODEOWNERS` first, then the repository root and `docs/CODEOWNERS`.
  GitLab checks the repository root first, then `docs/CODEOWNERS` and
  `.gitlab/CODEOWNERS`. Bitbucket checks the repository root before
  `.bitbucket/CODEOWNERS`; Codeberg (which runs Forgejo) checks the
  root before `.forgejo/CODEOWNERS`. Self-hosted hosts that cannot be
  told apart from the URL fall back to the root-first order (root, then
  the platform directory). The first file found in the platform's order
  is the one evaluated (src/codeowners.rs).
- **Matching reuses the gitignore matcher** (gix-ignore, the gitoxide
  matcher): CODEOWNERS patterns are a subset of gitignore (no negation, no
  character ranges, no escape handling), so the matcher answers whether a
   pattern covers the `.git-veil/` directory (which carries the
   verifying key beside the keyring it protects),
  last-match-wins. GitHub skips invalid negation lines, so this advisory
  check skips `!` patterns too. Owner strings are not validated - only the question
  does any pattern match these paths is answered. Gitea and Forgejo use a
  different pattern language; the gitignore matcher may produce false
  negatives there, and the warning is non-blocking, so a false negative
  only costs an unnecessary reminder.
- **`git-veil init --tips` suggests, once, in plain text.** After
  initializing `.git-veil/`, the opt-in tip names the trust-critical paths
  and the lines to add, with no prompt, no stdin and no file creation. The
  tool never creates a CODEOWNERS file.
- **`git-veil trust --tips` warns when the trust anchor is not review-gated.**
  Algorithm 2's final step: after a successful pin (proof or import), an
  opt-in, non-blocking warning is printed when no CODEOWNERS file covers the
  trust-critical paths. The warning never refuses and never alters the
  exit code.
- **Suppression is deliberate and bound to the pin.** A user who does not
  want CODEOWNERS and does not want the reminder suppresses it per pinned
  repository: `git-veil trust --suppress-codeowners` records the
  repository id in the key store (`codeowners-suppression`, outside the
  repository and attacker-proof) at the same moment the possession proof
  or import pins the anchor. Only the pin-creation command can write the
  entry, so creating a suppression requires holding the machine that
  proved possession of the signing key - the possession proof is the
  signature on the suppression. Suppressed repositories print no
  CODEOWNERS warning.

## Tracked manifest and directory archives

`.git-veil/tracked.json` is the committed, unsigned manifest. It accepts both
legacy string entries and typed object entries so a hidden path's kind does not
depend on what happens to be on disk:

```json
{
  "files": [
    ".env",
    { "path": "docs/confidential", "kind": "directory" }
  ]
}
```

A string entry and an object entry without `kind` both mean `kind: file`. New
writes preserve the legacy string form for files and emit
`{ "path": "...", "kind": "directory" }` for directories. No data migration is
required: the new reader accepts existing manifests, and old readers continue to
accept file-only manifests. Old readers necessarily refuse a manifest once it
contains a directory entry. Manifest shape is validated with generated RFC 8927
JTD validators before any normalization; applying the missing-kind default is
normalization after validation. A path has exactly one kind. Changing its kind
requires `remove-file` followed by `add-file`. No tracked path may be an
ancestor or descendant of another tracked path: overlapping file and directory
secrets would make shredding, change detection, and revocation ambiguous. The
manifest loader validates every path and every invariant before any command
uses it (`TrackedFiles::load`, `TrackedEntry`, `TrackedKind`,
src/tracked_files.rs). Path-safety refusals exit 71; duplicate, overlapping,
kind-conflicting, or malformed typed entries exit 75 (`InvalidManifest`).

`add-file` accepts either a regular file or a directory. A directory is tracked
as one path and one sibling `<path>.secret` ciphertext. The directory root and
every existing ancestor are checked without following symlinks; a symlink root
is refused. Directory contents are walked again at hide time because the tree
can change after tracking. Any symlink or non-regular file inside the tree is
refused with exit 71. `allow` uses the same root containment rule and records
consent for the directory path, not for each inner file.

### Deterministic directory archive

A directory plaintext is packed as a deterministic tar stream and compressed
once with gzip. The compressed bytes are encrypted by the existing per-file age
path; the archive carries no encryption of its own. The tar writer
(`pack_directory`, src/directory_archive.rs) emits entries in bytewise path
order, uses `/` separators, includes explicit directory entries, fixes mtime,
uid, and gid at zero, leaves uname and gname empty, and normalizes modes.
Directory modes become 0755; file modes become 0755 when any executable bit is
set and 0644 otherwise. The tracked root itself is not prepended to entry
names. The gzip stream fixes its mtime at zero, sets the OS byte to unknown,
and carries no filename or comment.

The reader (`parse_directory_archive`, src/directory_archive.rs) validates the
complete archive before extraction or export. Packing and reading enforce two
resource limits before processing entries: at most 100,000 entries and at most
256 MiB of uncompressed file content. Exceeding either limit refuses with exit
70. The reader refuses:

- absolute, drive-qualified, UNC, empty, NUL-containing, or backslash-containing
  names;
- empty, `.` or `..` path components;
- duplicate names and file/directory prefix collisions;
- symlinks, hard links, and other non-regular entries;
- malformed gzip, truncated or malformed tar, unknown tar extension headers,
  and declared sizes that do not match the bytes read.

Violations exit 71 when they are path-safety violations and 74 when the bytes
are not a valid git-veil directory archive. The archive parser's containment
helper is defence in depth, not the primary validator: git-veil applies the
stricter rules above to every entry name.

$$
\begin{array}{l}
\textbf{function } \textsc{PackDirectory}(\mathit{root}) \\
\quad \mathit{entries} \leftarrow \textsc{WalkNoSymlinks}(\mathit{root}) \quad . \ \text{regular files and directories only; exit 71 otherwise} \\
\quad \mathit{entries} \leftarrow \text{sort by bytewise repo-relative path} \\
\quad \mathit{tar} \leftarrow \text{empty deterministic tar stream} \\
\quad \textbf{for all } e \in \mathit{entries} \textbf{ do} \\
\quad\quad h \leftarrow \text{normalized tar header for } e \quad . \ \text{mtime, uid, gid = 0; dir 0755; file 0644 or 0755 by executable bit} \\
\quad\quad \text{append } h \text{ and } e.\mathit{bytes} \textbf{ to } \mathit{tar} \\
\quad \textbf{return } \textsc{FixedGzip}(\mathit{tar}) \quad . \ \text{mtime 0, OS unknown, no filename or comment} \\
\textbf{end function} \\[2mm]
\textbf{function } \textsc{ValidateDirectoryArchive}(\mathit{bytes}) \\
\quad \mathit{tar} \leftarrow \textsc{BoundedGunzip}(\mathit{bytes}) \quad . \ \text{malformed input exits 74; over-limit input exits 70} \\
\quad \mathit{archive} \leftarrow \text{parse the strict tar stream} \quad . \ \text{malformed input exits 74} \\
\quad \textbf{for all } e \in \mathit{archive} \textbf{ do} \\
\quad\quad \textbf{guard } \textsc{SafeArchiveName}(e.\mathit{name}) \land e.\mathit{kind} \in \{file, directory\} \\
\quad\quad\quad \textbf{else refuse} \quad . \ \text{exit 71 for unsafe names or links; 74 for invalid archive structure} \\
\quad \textbf{guard names are unique and prefix-free} \quad . \ \text{exit 74 otherwise} \\
\quad \textbf{return } \mathit{archive} \\
\textbf{end function}
\end{array}
$$

<p align="center">
<strong>Algorithm 11 - Directory archive packing and validation</strong>
</p>

### Directory hide, reveal, and archive export

Directory hide reuses the file-hide trust, permission, tracked-membership,
ciphertext-ignore refusal, and plaintext-ignore warning gates. Whenever the
plaintext directory is present, scoped directory hide additionally requires a
directory-specific allowance, even when a ciphertext already exists. Directory
consent is distinct from file consent, so an attacker cannot flip a manifest
entry from file to directory and reuse the established-ciphertext exemption to
exfiltrate a tree. A fresh clone deliberately allows the directory once before
its first scoped hide. `rotate` remains allowance-free because it reads only
ciphertext. Phase 1 walks and validates the tree, enforces the entry and size
limits, packs the archive, and encrypts it in memory. Any packing or encryption
failure leaves the tree and every ciphertext unchanged. Phase 2 writes the one
ciphertext atomically. Phase 3 applies the existing best-effort shredding
discipline to the exact file set that was packed, then removes empty
directories. Files that appear after packing are never deleted; an unexplained
remainder makes the command fail rather than silently claiming the tree is
gone. `--keep-plaintext` skips phase 3.

Directory reveal verifies the ring, decrypts and validates the complete archive,
and refuses if the destination already exists (exit 71). It also refuses when
the destination root or any archived file path is tracked in git (exit 43).
Extraction goes to a fresh sibling staging directory. Only after every entry
has been written and validated does one same-volume rename publish the tree at
the destination. A validation, decryption, or staging failure removes the
staging directory and leaves the destination untouched. The rename is the
publication point; as with per-file atomic replacement, this is not a promise
of crash atomicity across arbitrary filesystem failures.

`export-archive <tracked-directory> <output-path>` is the directory counterpart to
`cat`: it verifies the ring, decrypts the ciphertext, validates the complete
archive, and writes the exact decrypted archive bytes to the operator-selected
path without unpacking or repacking. The output path may be outside the
repository. Its parent must already exist, the final path must not exist, and
a final-component symlink is refused. On Unix the new file is mode 0600. If the
output is inside the repository and not gitignored, the command warns with
error code 41 but does not rewrite ignore rules. `cat` remains file-only and
refuses a tracked directory rather than printing archive bytes or listing names.

`changes` on a directory packs the current tree with the same deterministic
writer, compares it with the decrypted archive, and reports differing inner
paths. Added and removed entries are reported as changes. `rotate` continues to
treat the ciphertext as opaque bytes, so a directory secret rotates without
reading or creating plaintext. `remove-file` removes the manifest entry and, by
default, the sibling ciphertext; it does not delete a revealed plaintext tree.

$$
\begin{array}{l}
\textbf{upon } \textsc{HideDirectory}(\mathit{p}) \\
\quad \textsc{VerifyKeyring}; \text{ resolve } p; \text{ guard typed entry } (p, directory) \textbf{ else exit 71} \\
\quad \text{run Algorithm 9's ignore gates and require directory-specific allowance for } p \\
\quad \mathit{archive} \leftarrow \textsc{PackDirectory}(p) \\
\quad \mathit{ciphertext} \leftarrow \textsc{Encrypt}(\mathit{archive}, \mathit{ring}) \\
\quad \textsc{WriteAtomic}(p.\mathit{secret}, \mathit{ciphertext}) \\
\quad \textbf{if keep-plaintext then return} \\
\quad \textsc{ShredPackedFiles}(p); \textsc{RemoveEmptyDirectories}(p) \\
\textbf{end upon} \\[2mm]
\textbf{upon } \textsc{RevealDirectory}(\mathit{p}) \\
\quad \textsc{VerifyKeyring}; \text{ resolve } p; \text{ guard typed entry } (p, directory) \textbf{ else exit 71} \\
\quad \textbf{guard destination is absent} \quad . \ \text{exit 71; never replace an existing tree} \\
\quad \mathit{ciphertext} \leftarrow \text{read } p.\mathit{secret} \\
\quad \mathit{archive} \leftarrow \textsc{Decrypt}(\mathit{ciphertext}) \\
\quad \mathit{archive} \leftarrow \textsc{ValidateDirectoryArchive}(\mathit{archive}) \\
\quad \textbf{guard root and every archived file path are not tracked in git} \quad . \ \text{exit 43} \\
\quad \mathit{staging} \leftarrow \text{fresh sibling directory of } p \\
\quad \textbf{for all } e \in \mathit{archive} \textbf{ do write } e \text{ under } \mathit{staging} \\
\quad \textsc{Rename}(\mathit{staging}, p) \quad . \ \text{single publication point} \\
\textbf{end upon} \\[2mm]
\textbf{upon } \textsc{ExportArchive}(\mathit{p}, \mathit{out}) \\
\quad \textsc{VerifyKeyring}; \text{ resolve } p; \text{ guard typed entry } (p, directory) \textbf{ else exit 71} \\
\quad \textbf{guard parent}(out) \text{ exists and } out \text{ is absent and not a symlink} \quad . \ \text{exit 71} \\
\quad \mathit{ciphertext} \leftarrow \text{read } p.\mathit{secret} \\
\quad \mathit{archive} \leftarrow \textsc{Decrypt}(\mathit{ciphertext}) \\
\quad \textsc{ValidateDirectoryArchive}(\mathit{archive}) \\
\quad \textsc{WriteNewAtomicMode}(out, \mathit{archive}, 0600) \quad . \ \text{exact bytes; no unpack; no overwrite} \\
\quad \textbf{if } out \text{ is inside the repository and not gitignored then warn with code 41} \\
\textbf{end upon}
\end{array}
$$

<p align="center">
<strong>Algorithm 12 - Directory hide, reveal, and archive export</strong>
</p>

### Directory security invariants

The Lean directory model (`formal/GitVeil/DirectoryArchive.lean`) machine-checks
the following properties of the abstract transition system:

1. A typed manifest has unique paths, one kind per path, and no overlapping
   ancestors.
2. Deterministic packing maps equal normalized trees to equal archive bytes.
3. Every accepted archive entry is relative, symlink-free, and contained under
   the staging root; unsafe names and links are rejected.
4. Directory hide and reveal cannot pass when the shared security gate fails.
5. Every scoped hide of an on-disk directory requires directory-specific
   allowance, including when a ciphertext is established; a refused hide
   preserves state. Rotation remains allowance-free because it reads no
   plaintext.
6. Refused pre-commit transitions preserve state, including resource,
   validation, destination-collision, and git-tracked-path refusals.
7. Reveal refuses an existing destination and never overwrites a git-tracked
   path.
8. Successful hide leaves the ciphertext present before plaintext shredding
   begins, preserving the "at worst both copies, never neither" invariant.
9. Archive export writes the exact decrypted bytes to a new path and never invokes
   the unpacker or overwrites an existing destination.

The Rust/Lean correspondence test compares the pure archive-name validator and
directory gate cells with the Lean definitions. As with the existing gate
model, this does not prove archive parser correctness, filesystem race freedom,
Git ignore behavior, or the operating system's rename and shred semantics.

## Path safety

Tracked paths are repo-relative paths in `.git-veil/tracked.json`, each carrying
a file or directory kind. Four layers guard them:

$$
\begin{array}{l}
\textbf{function } \textsc{AcceptTrackedPath}(\mathit{input}) \\
\quad \textbf{guard } \mathit{input} \text{ is non-empty and relative, every component Normal} \quad \textbf{else refuse} \ . \ \text{exit 71 (} \texttt{validate\_tracked\_path} \text{)} \\
\quad \textbf{guard } \text{canonicalise}(\mathit{input}, \text{symlinks resolved, } \texttt{..} \text{ collapsed}) \subseteq \text{repository root} \\
\quad\quad \textbf{else refuse} \ . \ \text{exit 71; a link to } \text{/home/victim/.ssh/id\_rsa} \text{ fails here at add time} \\
 \quad \textbf{guard } \text{every existing ancestor and the final component are lstat-checked from the canonical root} \\
 \quad \textbf{guard } \text{ciphertext path} = \langle \text{plaintext}.secret \rangle \text{ inside the repository root and its own component walk passes} \\
 \quad\quad \textbf{else refuse} \ . \ \text{exit 71; a ciphertext symlink is refused} \\
\textbf{end function} \\[2mm]
\textbf{upon } \textsc{Reveal} \text{ (the decryption-write gate)} \\
\quad \textbf{guard } \text{the target plaintext is not tracked in the git index, case-insensitively} \\
\quad\quad \textbf{else refuse} \ . \ \text{exit 43, naming the path; cat is not gated, it never writes} \\
\textbf{end upon}
\end{array}
$$

<p align="center">
<strong>Algorithm 10 - AcceptTrackedPath - and the decryption-write gate</strong>
</p>

Layer 1 is `validate_tracked_path`, layer 2 the add-time
canonicalise-and-reject (`resolve_repo_relative_input` with
`PathResolveMode::CanonicaliseRequireExists`), layer 3 the read-time
regular-file gate (`ensure_regular_file`; it walks every existing
ancestor and the final component from the canonical root and accepts only
a regular file or an absent final component), layer 4
`ensure_ciphertext_beside_plaintext`. Layers 1 to 4 fire on every use of a
tracked path in hide, reveal, cat, changes, rotate and remove-file.
a malicious committed tracked.json making git-veil read or write outside
the repository; tracking a symlink whose target is read into committed
ciphertext (hide) or printed (cat/changes) or written through
(reveal); any future drift in the ciphertext-path math reintroducing
an escape. The case-insensitive fallback in the decryption-write gate
exists because on the macOS and Windows default filesystems a case-variant
spelling (`BUILD.SH` vs `Build.sh`) resolves to the same file, so an
exact-match miss must still refuse when any case-variant of the path is in
the index; on case-sensitive filesystems the fallback can in principle
false-positive two genuinely distinct case-variant files - for a secrets
tool refusing beats overwriting. Which path-resolution contract each
command uses is pinned down per caller in `PathResolveMode`
(src/tracked_files.rs).

## Output policy: silent unix, opt-in tips

Every command's default output follows Unix stream conventions so stdout
stays usable by scripts and stderr means failure:

- **Introspection commands** — the ones run again and again just to see
  what is going on (`list`, `list-keys`, `verify-keys`, `whoami`,
  `repo-id`, `fingerprint`, `cat`, `changes`) — are pure unix. An error
  prints to stderr and exits nonzero with its documented code. Success
  exits 0: data commands print bare data on stdout, one value per line,
  with no header, bullets or decoration (`list-keys` pairs, `list`
  paths, single bare values for `whoami` and `repo-id`); pure checks
  print nothing at all (`verify-keys`, the unchanged files of
  `changes`). Empty data is empty stdout.
- **Setup and mutating commands** report what they did on stdout
  (`added 2 files`, `Decrypted: .env`, `files hidden`). They do not print
  optional next-step advice by default. `--tips` opts into that advice on
  stderr: the rotate reminder after `add-key`/`remove-key`, the CODEOWNERS
  suggestion and warning (`init`, `trust`), and the `export-pin` out-of-band
  guidance. Tips are never errors and never change an exit code. Keeping
  them opt-in prevents a successful command from adding unsolicited
  diagnostics to a pipeline while preserving the guided setup path for a
  human operator.

The global `--tips` flag is for setup and trust ceremonies that have a useful
next action. Everyday `add-file`, `remove-file`, `reveal`, and `hide` use
their normal factual output and do not need tips. A command that succeeds
with tips still exits 0; a failed command exits nonzero and writes its error
to stderr.

Exit codes are unaffected by this policy: they are governed by
[Exit codes](#exit-codes) below.

## Exit codes

Every deliberate failure exits with a documented code (`ExitCode`,
src/exit_codes.rs); errors without a specific code exit 1, and clap usage
errors exit 2. `git-veil error-codes` prints this table; it is public API -
codes are never renumbered, only appended.

| Code | Name                        | Meaning |
|-----:|------------------------------|---------|
| 1    | GeneralError                 | Failure without a more specific code |
| 2    | Usage                        | Command-line usage error |
| 10   | NoTrustRecord                | Committed trust.json has no entry for this repository; run `git-veil trust` |
| 11   | NoTrustPin                   | No local trust pin on this machine; run `git-veil trust` |
| 12   | TrustMismatch                | Committed trust.json disagrees with this machine's pin; re-pin if intended |
| 13   | TrustRepoIdMismatch          | repo_id argument does not match the one derived from the remote |
| 14   | KeyringRollback              | Keyring version is below this machine's freshness baseline; re-`trust` if the rollback is intended |
| 20   | NoSigningKey                 | No Ed25519 signing key in the key store; create one and back it up |
| 21   | NoX25519PrivateKey           | No X25519 private key in the key store matching your keyring entry; create and import one |
| 22   | PrincipalNotInKeyring        | Your principal is not in the signed keyring; ask the owner to add you with `add-key` |
| 30   | UnsafeKeyStorePermissions    | Key store directory or private key file is group/world accessible |
| 40   | CiphertextIgnored            | A `.secret` ciphertext path is git-ignored (fatal in `hide`; warning in `add-file`) |
| 41   | PlaintextNotIgnored          | Tracked plaintext on disk is not git-ignored (warning; exit stays 0) |
| 42   | OrphanedCiphertext           | A committed `.secret` ciphertext path is not tracked; `rotate` refuses (see "Orphaned ciphertext") |
| 43   | PlaintextTracked             | The plaintext is tracked in git (fatal in `reveal`; see "Ignore safety" gate 4) |
| 60   | DecryptionFailed             | Ciphertext could not be decrypted with the local private key |
| 61   | EncryptionFailed             | Encryption failed |
| 62   | KeyParseFailure              | A key, keyring or signature could not be parsed |
| 63   | SignatureVerificationFailed  | Keyring signature missing or invalid |
| 70   | Refused                      | Policy refusal (e.g. `init` over established trust, `clean` without `--yes`, `rotate` without a due ring-change stamp) |
| 71   | UnsafePath                   | Path-safety refusal (symlink, outside repository, unsafe tracked path) |
| 72   | UnintendedEncryption         | `hide` refuses to first-encrypt a tracked path never allowed on this machine (see "Allowance") |
| 73   | DuplicatePrincipalLabel      | `add-key` refuses a keyring label that already exists; a key is never replaced (a lost key needs full removal, then a fresh `add-key`) |
| 74   | InvalidDirectoryArchive     | Decrypted bytes are not a valid git-veil directory archive, or use an unsupported archive structure |
| 75   | InvalidManifest             | The typed tracked manifest is invalid: a duplicate, overlapping, kind-conflicting, or malformed typed entry |
