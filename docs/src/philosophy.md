# Philosophy

git-veil is a security tool for intentional work. Its interface should make the operator's meaning explicit, especially when the operator is an AI acting on a human's behalf. Convenience is valuable only when it does not make authority, scope, or consequences ambiguous.

## Explicit intent

Name the object, its type, and the operation. File intent is not directory intent. File consent is not directory consent. A change between file and directory is a new security-sensitive action requiring fresh consent.

Auto-detection may check an explicitly declared type. It must never choose the type or silently enlarge what an operation may read, write, encrypt, or destroy.

Exact paths are preferable to implicit selection. Deliberate verbosity leaves evidence that a person or model can inspect. A mismatch should stop the work immediately: `expected a file, found a directory` is a useful security result, not friction to engineer away.

## Semantics and mechanics

Shared mechanics do not imply shared semantics. Encryption, atomic writes, path handling, and shredding can be common machinery without making files and directories interchangeable.

Do not erase meaningful distinctions merely to reuse a pipeline. A smaller program produced by duck-typing unlike things can contain more security complexity than a longer program with plain, separate, exhaustive cases. Complexity lives in interactions, implicit branches, and forgotten exceptions, not only in line count.

Use immutable values, strong types, and exhaustive reasoning at security boundaries. The type system should make a missing file-versus-directory case visible. Consent must remain attached to the kind of object to which it was granted.

## Ordinary data, not filesystem emulation

A directory secret is an atomic batch of ordinary files and nested directories containing configuration and confidential material. It is a namespace and a manifest: names identify content; nested names contain separators. It is not a promise to reproduce a filesystem.

Git's own model is instructive: a tree is a list of names, kinds, and content identifiers, not a preservation of every property of the host filesystem. The internal archive is likewise only a deterministic manifest and serialization of the batch. It is not the feature's semantic purpose and must not import archive-format behavior into the security model.

The feature does not preserve or emulate inodes, links, junctions, devices, mount redirection, executable state, ownership, timestamps, or other platform-specific metadata. It does not aspire to be a backup tool or general archive manager.

The supported case is deliberately narrow: ordinary, non-executable files in ordinary directories. Every additional filesystem complication is another adversarial input and another obligation to reason correctly. Reject it. Unusual material can be transformed explicitly by scripts outside git-veil and the resulting ordinary file can then be tracked.

## Fail closed; never auto-fix

Unexpected type, permissions, path shape, filesystem structure, or destination state stops the operation. Do not silently chmod, repair, overwrite, relink, rename, or delete the anomaly and continue on the operator's behalf. Automatic repair can conceal a bait-and-switch and teach the operator to accept it.

An existing destination is not a clean slate. A suspicious path is not a harmless variation. An unsupported platform property is not permission to approximate safety. Require a deliberate human remedy.

Refusal is the security model working. There must be no convenience flag whose real meaning is `I did not inspect the anomaly; proceed anyway`.

## Plaintext has a deliberate lifecycle

Plaintext belongs in the named, gitignored, repository-local working tree only while it is being edited. Encryption completes and becomes durable before plaintext deletion begins. Hide removes plaintext by default; retaining it requires an explicit choice.

Reveal recreates the batch only into an absent destination with restrictive permissions from creation. It never overwrites an existing tree. A retained tree must be moved aside deliberately before another reveal.

Persistent exported archives and scattered scratch copies encourage unowned plaintext. They are not the normal workflow. Location alone provides no safety: repository-local and external storage both require explicit permissions, containment, and cleanup.

## Atomic batches and honest recovery

The batch is one versioned unit. Every member is prepared and validated before destructive publication. The archive provides one encrypted storage object, while the established per-file security invariants continue to apply to every member or explicitly at batch scope.

Idempotency means reconciliation to a known state, not blindly repeating destructive work against changed input. A partially deleted tree must never be repacked as though it were complete. Recovery must use the durable ciphertext and an explicit transaction or quarantine protocol that processes only the original validated snapshot.

Claims of atomicity, shredding, durability, and rollback resistance must name their real boundaries. Do not turn a useful mechanism into a broader promise through documentation.

## Minimal surface, maximal clarity

Prefer fewer concepts and fewer implicit interactions, not merely fewer lines. Straight-line code and modest duplication are acceptable when they keep security cases separate and obvious. Shared machinery is valuable only after the semantic boundary is proven identical.

Do not add ZIP support, general archive operations, transparent encryption filters, glob tracking, external plaintext roots, or platform exotica for completeness. Each new capability must justify its attack surface and its effect on operator intent.

## Verification is part of the design

Security claims require adversarial evidence on every supported operating system. Path normalization, filesystem classification, permissions, links, special files, type transitions, and crash recovery need permanent platform-specific regressions and structured fuzzing.

The ordinary case must be tested, but so must every rejected non-ordinary case. A platform adapter cannot claim a uniform guarantee where its implementation merely approximates one.

Formal models describe explicit state and invariants; they do not prove parser correctness, filesystem race freedom, operating-system behavior, or physical erasure. Correspondence must exercise production behavior rather than duplicated idealized predicates.

## Human and AI operators

Automation does not remove the need for intentionality; it increases the need for legible intent. Commands and refusals should give an AI and its human reviewer an opportunity to notice that the world differs from their assumptions.

git-veil should not think on the operator's behalf about what is safe to encrypt, reveal, repair, or destroy. It should make those decisions explicit, bounded, reviewable, and difficult to confuse.
