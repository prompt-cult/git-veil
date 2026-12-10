# Directory secrets

A tracked directory is one git-veil secret. Its tree is packed into a
deterministic tar.gz archive and encrypted as one `<directory>.secret`; inner
filenames do not become separate manifest entries.

```sh
git-veil add-file docs/confidential
git-veil hide docs/confidential
```

The normal loop is `reveal` to materialise the tree, edit, then `hide` again:

```sh
git-veil reveal docs/confidential
git-veil hide docs/confidential
```

To inspect the archive without materialising the tree, export the exact
decrypted tar.gz to a new path:

```sh
git-veil export-archive docs/confidential "$HOME/inspection/confidential.tar.gz"
```

`export-archive` does not unpack or repack the archive. The output must not
already exist, and on Unix it is created mode 0600. Treat it as plaintext
secret material.

Directory tracking preserves the existing trust, keyring, gitignore, and
ciphertext rules. It additionally enforces:

- a directory-specific allowance for every scoped hide of an on-disk directory;
- no symlinks, hard links, or non-regular files in the tree or archive;
- no existing destination on reveal, and no git-tracked output path;
- staged extraction before one publication rename;
- at most 100,000 entries and 256 MiB of uncompressed file content.

Unchanged trees produce byte-identical decrypted tar.gz payloads. Age
ciphertext bytes are still expected to change because encryption uses fresh
randomness.

See [Commands](commands.md) for command mechanics and the
[Design specification](design.md#tracked-manifest-and-directory-archives) for
the archive format, path rules, state transitions, and exit codes. The
machine-checked model and its proof boundary are documented in
[`formal/README.md`](https://github.com/prompt-cult/git-veil/blob/main/formal/README.md#directory-archive-model-gitveildirectoryarchivelean).
