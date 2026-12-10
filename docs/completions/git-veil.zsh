#compdef git-veil

autoload -U is-at-least

_git-veil() {
    typeset -A opt_args
    typeset -a _arguments_options
    local ret=1

    if is-at-least 5.2; then
        _arguments_options=(-s -S -C)
    else
        _arguments_options=(-s -C)
    fi

    local context curcontext="$curcontext" state line
    _arguments "${_arguments_options[@]}" : \
'--dangerously-skip-permissions-check[Bypass the key store permission checks (also\: GIT_VEIL_SKIP_PERMISSIONS=1)]' \
'--tips[Print optional next-step guidance for successful setup and trust commands]' \
'-h[Print help]' \
'--help[Print help]' \
'-V[Print version]' \
'--version[Print version]' \
":: :_git-veil_commands" \
"*::: :->git-veil" \
&& ret=0
    case $state in
    (git-veil)
        words=($line[1] "${words[@]}")
        (( CURRENT += 1 ))
        curcontext="${curcontext%:*:*}:git-veil-command-$line[1]:"
        case $line[1] in
            (init)
_arguments "${_arguments_options[@]}" : \
'--git-remote=[Git remote name]:REMOTE:_default' \
'--git-veil-home=[Key store directory (default\: \$GIT_VEIL_HOME or \$HOME/.git-veil). The store and its pins are the trust boundary for every repository that uses it]:KEY_STORE:_files' \
'-q[Legacy opt-out for setup guidance; tips are already off by default]' \
'--quiet[Legacy opt-out for setup guidance; tips are already off by default]' \
'--suppress-codeowners[Suppress the CODEOWNERS warning for this pinned repository; the suppression is recorded in the key store next to the pin]' \
'--dangerously-skip-permissions-check[Bypass the key store permission checks (also\: GIT_VEIL_SKIP_PERMISSIONS=1)]' \
'--tips[Print optional next-step guidance for successful setup and trust commands]' \
'-h[Print help (see more with '\''--help'\'')]' \
'--help[Print help (see more with '\''--help'\'')]' \
':verifying_key -- Path to the repo owner'\''s Ed25519 verifying key file, from outside the repository:_files' \
&& ret=0
;;
(import)
_arguments "${_arguments_options[@]}" : \
'--git-veil-home=[Key store directory (default\: \$GIT_VEIL_HOME or \$HOME/.git-veil)]:KEY_STORE:_files' \
'--dangerously-skip-permissions-check[Bypass the key store permission checks (also\: GIT_VEIL_SKIP_PERMISSIONS=1)]' \
'--tips[Print optional next-step guidance for successful setup and trust commands]' \
'-h[Print help (see more with '\''--help'\'')]' \
'--help[Print help (see more with '\''--help'\'')]' \
'*::files -- File(s) containing AGE-SECRET-KEY-1... lines (age-keygen output works as-is):_default' \
&& ret=0
;;
(export)
_arguments "${_arguments_options[@]}" : \
'--outfile=[Write the public key encoding to this file instead of stdout]:OUTPUT:_files' \
'--git-veil-home=[Key store directory (default\: \$GIT_VEIL_HOME or \$HOME/.git-veil)]:KEY_STORE:_files' \
'--dangerously-skip-permissions-check[Bypass the key store permission checks (also\: GIT_VEIL_SKIP_PERMISSIONS=1)]' \
'--tips[Print optional next-step guidance for successful setup and trust commands]' \
'-h[Print help (see more with '\''--help'\'')]' \
'--help[Print help (see more with '\''--help'\'')]' \
':identifier -- X25519 public key encoding (age1xxxx) of the key to export:_default' \
&& ret=0
;;
(forget)
_arguments "${_arguments_options[@]}" : \
'--git-veil-home=[Key store directory (default\: \$GIT_VEIL_HOME or \$HOME/.git-veil)]:KEY_STORE:_files' \
'--yes[Confirm destructive removal\: required when the target is the only private key in the store]' \
'--dangerously-skip-permissions-check[Bypass the key store permission checks (also\: GIT_VEIL_SKIP_PERMISSIONS=1)]' \
'--tips[Print optional next-step guidance for successful setup and trust commands]' \
'-h[Print help (see more with '\''--help'\'')]' \
'--help[Print help (see more with '\''--help'\'')]' \
':identifier -- Exact X25519 public key encoding (age1xxxx) of the key to remove:_default' \
&& ret=0
;;
(trust)
_arguments "${_arguments_options[@]}" : \
'--import=[Import a pin-file produced by git-veil export-pin on a machine holding the signing key]:PIN_FILE:_files' \
'--git-remote=[Git remote name]:REMOTE:_default' \
'--git-veil-home=[Key store directory (default\: \$GIT_VEIL_HOME or \$HOME/.git-veil). The store and its pins are the trust boundary for every repository that uses it]:KEY_STORE:_files' \
'--suppress-codeowners[Suppress the CODEOWNERS warning for this pinned repository; the suppression is recorded in the key store next to the pin]' \
'--dangerously-skip-permissions-check[Bypass the key store permission checks (also\: GIT_VEIL_SKIP_PERMISSIONS=1)]' \
'--tips[Print optional next-step guidance for successful setup and trust commands]' \
'-h[Print help (see more with '\''--help'\'')]' \
'--help[Print help (see more with '\''--help'\'')]' \
&& ret=0
;;
(export-pin)
_arguments "${_arguments_options[@]}" : \
'--outfile=[Write the pin to a file instead of stdout - must be OUTSIDE the repository worktree]:OUTPUT:_files' \
'--git-remote=[Git remote name]:REMOTE:_default' \
'--git-veil-home=[Key store directory (default\: \$GIT_VEIL_HOME or \$HOME/.git-veil)]:KEY_STORE:_files' \
'--dangerously-skip-permissions-check[Bypass the key store permission checks (also\: GIT_VEIL_SKIP_PERMISSIONS=1)]' \
'--tips[Print optional next-step guidance for successful setup and trust commands]' \
'-h[Print help (see more with '\''--help'\'')]' \
'--help[Print help (see more with '\''--help'\'')]' \
':repo_id -- Repository ID (e.g., fara+simbo1905@github.com):_default' \
&& ret=0
;;
(fingerprint)
_arguments "${_arguments_options[@]}" : \
'--dangerously-skip-permissions-check[Bypass the key store permission checks (also\: GIT_VEIL_SKIP_PERMISSIONS=1)]' \
'--tips[Print optional next-step guidance for successful setup and trust commands]' \
'-h[Print help (see more with '\''--help'\'')]' \
'--help[Print help (see more with '\''--help'\'')]' \
':label -- Principal label (keyring principal) or repository id (owner key):_default' \
':public_key -- Public key encoding\: bech32 X25519 public key (age1xxxx) or 64-hex Ed25519 verifying key:_default' \
&& ret=0
;;
(add-key)
_arguments "${_arguments_options[@]}" : \
'--git-remote=[Git remote name]:REMOTE:_default' \
'--signing-key=[Signing key to use\: its full 64-hex Ed25519 verifying key (default\: the key matching the pinned fingerprint)]:VERIFYING_KEY:_default' \
'--git-veil-home=[Key store directory (default\: \$GIT_VEIL_HOME or \$HOME/.git-veil)]:KEY_STORE:_files' \
'--dangerously-skip-permissions-check[Bypass the key store permission checks (also\: GIT_VEIL_SKIP_PERMISSIONS=1)]' \
'--tips[Print optional next-step guidance for successful setup and trust commands]' \
'-h[Print help (see more with '\''--help'\'')]' \
'--help[Print help (see more with '\''--help'\'')]' \
':email -- Collaborator'\''s email:_default' \
':public_key -- The collaborator'\''s bech32 X25519 public key encoding (age1xxxx), pasted literally:_default' \
&& ret=0
;;
(remove-key)
_arguments "${_arguments_options[@]}" : \
'--git-remote=[Git remote name]:REMOTE:_default' \
'--signing-key=[Signing key to use\: its full 64-hex Ed25519 verifying key (default\: the key matching the pinned fingerprint)]:VERIFYING_KEY:_default' \
'--git-veil-home=[Key store directory (default\: \$GIT_VEIL_HOME or \$HOME/.git-veil)]:KEY_STORE:_files' \
'--dangerously-skip-permissions-check[Bypass the key store permission checks (also\: GIT_VEIL_SKIP_PERMISSIONS=1)]' \
'--tips[Print optional next-step guidance for successful setup and trust commands]' \
'-h[Print help (see more with '\''--help'\'')]' \
'--help[Print help (see more with '\''--help'\'')]' \
':email -- Email of the collaborator to remove:_default' \
&& ret=0
;;
(add-file)
_arguments "${_arguments_options[@]}" : \
'*--force=[Explicitly add this .secret plaintext path (repeat for each forced file)]:FILE:_default' \
'--git-remote=[Git remote name (derives the repository id for the allowance store)]:REMOTE:_default' \
'--dangerously-skip-permissions-check[Bypass the key store permission checks (also\: GIT_VEIL_SKIP_PERMISSIONS=1)]' \
'--tips[Print optional next-step guidance for successful setup and trust commands]' \
'-h[Print help (see more with '\''--help'\'')]' \
'--help[Print help (see more with '\''--help'\'')]' \
'*::files -- File(s) to add:_default' \
&& ret=0
;;
(allow)
_arguments "${_arguments_options[@]}" : \
'--git-remote=[Git remote name (derives the repository id for the allowance store)]:REMOTE:_default' \
'--dangerously-skip-permissions-check[Bypass the key store permission checks (also\: GIT_VEIL_SKIP_PERMISSIONS=1)]' \
'--tips[Print optional next-step guidance for successful setup and trust commands]' \
'-h[Print help (see more with '\''--help'\'')]' \
'--help[Print help (see more with '\''--help'\'')]' \
'*::files -- File(s) to allow:_default' \
&& ret=0
;;
(remove-file)
_arguments "${_arguments_options[@]}" : \
'--keep-ciphertext[Leave the <name>.secret ciphertext in place (hide will refuse it as an orphan)]' \
'--dangerously-skip-permissions-check[Bypass the key store permission checks (also\: GIT_VEIL_SKIP_PERMISSIONS=1)]' \
'--tips[Print optional next-step guidance for successful setup and trust commands]' \
'-h[Print help (see more with '\''--help'\'')]' \
'--help[Print help (see more with '\''--help'\'')]' \
'*::files -- File(s) to remove:_default' \
&& ret=0
;;
(list)
_arguments "${_arguments_options[@]}" : \
'--dangerously-skip-permissions-check[Bypass the key store permission checks (also\: GIT_VEIL_SKIP_PERMISSIONS=1)]' \
'--tips[Print optional next-step guidance for successful setup and trust commands]' \
'-h[Print help (see more with '\''--help'\'')]' \
'--help[Print help (see more with '\''--help'\'')]' \
&& ret=0
;;
(hide)
_arguments "${_arguments_options[@]}" : \
'--git-remote=[Git remote name]:REMOTE:_default' \
'--git-veil-home=[Key store directory (default\: \$GIT_VEIL_HOME or \$HOME/.git-veil)]:KEY_STORE:_files' \
'--keep-plaintext[Skip best-effort shredding and leave plaintext files beside their ciphertexts]' \
'--dangerously-skip-permissions-check[Bypass the key store permission checks (also\: GIT_VEIL_SKIP_PERMISSIONS=1)]' \
'--tips[Print optional next-step guidance for successful setup and trust commands]' \
'-h[Print help (see more with '\''--help'\'')]' \
'--help[Print help (see more with '\''--help'\'')]' \
'*::files -- Tracked files to hide:_default' \
&& ret=0
;;
(rotate)
_arguments "${_arguments_options[@]}" : \
'--git-remote=[Git remote name]:REMOTE:_default' \
'--git-veil-home=[Key store directory (default\: \$GIT_VEIL_HOME or \$HOME/.git-veil)]:KEY_STORE:_files' \
'--dangerously-skip-permissions-check[Bypass the key store permission checks (also\: GIT_VEIL_SKIP_PERMISSIONS=1)]' \
'--tips[Print optional next-step guidance for successful setup and trust commands]' \
'-h[Print help (see more with '\''--help'\'')]' \
'--help[Print help (see more with '\''--help'\'')]' \
&& ret=0
;;
(reveal)
_arguments "${_arguments_options[@]}" : \
'--email=[Your email address]:EMAIL:_default' \
'--git-remote=[Git remote name]:REMOTE:_default' \
'--git-veil-home=[Key store directory (default\: \$GIT_VEIL_HOME or \$HOME/.git-veil)]:KEY_STORE:_files' \
'--dangerously-skip-permissions-check[Bypass the key store permission checks (also\: GIT_VEIL_SKIP_PERMISSIONS=1)]' \
'--tips[Print optional next-step guidance for successful setup and trust commands]' \
'-h[Print help (see more with '\''--help'\'')]' \
'--help[Print help (see more with '\''--help'\'')]' \
'*::files -- Tracked files to reveal:_default' \
&& ret=0
;;
(cat)
_arguments "${_arguments_options[@]}" : \
'--email=[Your email address]:EMAIL:_default' \
'--git-remote=[Git remote name]:REMOTE:_default' \
'--git-veil-home=[Key store directory (default\: \$GIT_VEIL_HOME or \$HOME/.git-veil)]:KEY_STORE:_files' \
'--dangerously-skip-permissions-check[Bypass the key store permission checks (also\: GIT_VEIL_SKIP_PERMISSIONS=1)]' \
'--tips[Print optional next-step guidance for successful setup and trust commands]' \
'-h[Print help (see more with '\''--help'\'')]' \
'--help[Print help (see more with '\''--help'\'')]' \
':file -- File to decrypt:_default' \
&& ret=0
;;
(export-archive)
_arguments "${_arguments_options[@]}" : \
'--email=[Your email address]:EMAIL:_default' \
'--git-remote=[Git remote name]:REMOTE:_default' \
'--git-veil-home=[Key store directory (default\: \$GIT_VEIL_HOME or \$HOME/.git-veil)]:KEY_STORE:_files' \
'--dangerously-skip-permissions-check[Bypass the key store permission checks (also\: GIT_VEIL_SKIP_PERMISSIONS=1)]' \
'--tips[Print optional next-step guidance for successful setup and trust commands]' \
'-h[Print help (see more with '\''--help'\'')]' \
'--help[Print help (see more with '\''--help'\'')]' \
':directory -- Tracked directory whose decrypted archive to export:_default' \
':output -- Destination path for the exact decrypted archive bytes:_files' \
&& ret=0
;;
(changes)
_arguments "${_arguments_options[@]}" : \
'--email=[Your email address]:EMAIL:_default' \
'--git-remote=[Git remote name]:REMOTE:_default' \
'--git-veil-home=[Key store directory (default\: \$GIT_VEIL_HOME or \$HOME/.git-veil)]:KEY_STORE:_files' \
'--dangerously-skip-permissions-check[Bypass the key store permission checks (also\: GIT_VEIL_SKIP_PERMISSIONS=1)]' \
'--tips[Print optional next-step guidance for successful setup and trust commands]' \
'-h[Print help (see more with '\''--help'\'')]' \
'--help[Print help (see more with '\''--help'\'')]' \
'*::files -- File(s) or directories to check (default\: all tracked paths):_default' \
&& ret=0
;;
(repo-id)
_arguments "${_arguments_options[@]}" : \
'--git-remote=[Git remote name]:REMOTE:_default' \
'--dangerously-skip-permissions-check[Bypass the key store permission checks (also\: GIT_VEIL_SKIP_PERMISSIONS=1)]' \
'--tips[Print optional next-step guidance for successful setup and trust commands]' \
'-h[Print help (see more with '\''--help'\'')]' \
'--help[Print help (see more with '\''--help'\'')]' \
&& ret=0
;;
(whoami)
_arguments "${_arguments_options[@]}" : \
'--email=[Email override]:EMAIL:_default' \
'--git-veil-home=[Key store directory (default\: \$GIT_VEIL_HOME or \$HOME/.git-veil)]:KEY_STORE:_files' \
'--dangerously-skip-permissions-check[Bypass the key store permission checks (also\: GIT_VEIL_SKIP_PERMISSIONS=1)]' \
'--tips[Print optional next-step guidance for successful setup and trust commands]' \
'-h[Print help (see more with '\''--help'\'')]' \
'--help[Print help (see more with '\''--help'\'')]' \
&& ret=0
;;
(verify-keys)
_arguments "${_arguments_options[@]}" : \
'--git-remote=[Git remote name]:REMOTE:_default' \
'--git-veil-home=[Key store directory (default\: \$GIT_VEIL_HOME or \$HOME/.git-veil)]:KEY_STORE:_files' \
'--dangerously-skip-permissions-check[Bypass the key store permission checks (also\: GIT_VEIL_SKIP_PERMISSIONS=1)]' \
'--tips[Print optional next-step guidance for successful setup and trust commands]' \
'-h[Print help (see more with '\''--help'\'')]' \
'--help[Print help (see more with '\''--help'\'')]' \
&& ret=0
;;
(list-keys)
_arguments "${_arguments_options[@]}" : \
'--git-remote=[Git remote name]:REMOTE:_default' \
'--git-veil-home=[Key store directory (default\: \$GIT_VEIL_HOME or \$HOME/.git-veil)]:KEY_STORE:_files' \
'--dangerously-skip-permissions-check[Bypass the key store permission checks (also\: GIT_VEIL_SKIP_PERMISSIONS=1)]' \
'--tips[Print optional next-step guidance for successful setup and trust commands]' \
'-h[Print help (see more with '\''--help'\'')]' \
'--help[Print help (see more with '\''--help'\'')]' \
&& ret=0
;;
(trust-permissions)
_arguments "${_arguments_options[@]}" : \
'--git-veil-home=[Key store directory (default\: \$GIT_VEIL_HOME or \$HOME/.git-veil)]:KEY_STORE:_files' \
'--dangerously-skip-permissions-check[Bypass the key store permission checks (also\: GIT_VEIL_SKIP_PERMISSIONS=1)]' \
'--tips[Print optional next-step guidance for successful setup and trust commands]' \
'-h[Print help (see more with '\''--help'\'')]' \
'--help[Print help (see more with '\''--help'\'')]' \
&& ret=0
;;
(error-codes)
_arguments "${_arguments_options[@]}" : \
'--dangerously-skip-permissions-check[Bypass the key store permission checks (also\: GIT_VEIL_SKIP_PERMISSIONS=1)]' \
'--tips[Print optional next-step guidance for successful setup and trust commands]' \
'-h[Print help (see more with '\''--help'\'')]' \
'--help[Print help (see more with '\''--help'\'')]' \
&& ret=0
;;
(clean)
_arguments "${_arguments_options[@]}" : \
'--yes[Confirm destruction of tracked state and any ciphertext. Required when the clean would destroy tracked files or their in-place \`<name>.secret\` ciphertext (which may be the only remaining copy)]' \
'--dangerously-skip-permissions-check[Bypass the key store permission checks (also\: GIT_VEIL_SKIP_PERMISSIONS=1)]' \
'--tips[Print optional next-step guidance for successful setup and trust commands]' \
'-h[Print help (see more with '\''--help'\'')]' \
'--help[Print help (see more with '\''--help'\'')]' \
&& ret=0
;;
(completions)
_arguments "${_arguments_options[@]}" : \
'--dangerously-skip-permissions-check[Bypass the key store permission checks (also\: GIT_VEIL_SKIP_PERMISSIONS=1)]' \
'--tips[Print optional next-step guidance for successful setup and trust commands]' \
'-h[Print help (see more with '\''--help'\'')]' \
'--help[Print help (see more with '\''--help'\'')]' \
':shell -- Shell to generate completions for:(bash elvish fish powershell zsh)' \
&& ret=0
;;
(manpages)
_arguments "${_arguments_options[@]}" : \
'--dangerously-skip-permissions-check[Bypass the key store permission checks (also\: GIT_VEIL_SKIP_PERMISSIONS=1)]' \
'--tips[Print optional next-step guidance for successful setup and trust commands]' \
'-h[Print help (see more with '\''--help'\'')]' \
'--help[Print help (see more with '\''--help'\'')]' \
'::output_dir -- Directory to write the .1 files into (default\: ./man):_files' \
&& ret=0
;;
(help)
_arguments "${_arguments_options[@]}" : \
":: :_git-veil__subcmd__help_commands" \
"*::: :->help" \
&& ret=0

    case $state in
    (help)
        words=($line[1] "${words[@]}")
        (( CURRENT += 1 ))
        curcontext="${curcontext%:*:*}:git-veil-help-command-$line[1]:"
        case $line[1] in
            (init)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(import)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(export)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(forget)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(trust)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(export-pin)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(fingerprint)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(add-key)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(remove-key)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(add-file)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(allow)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(remove-file)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(list)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(hide)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(rotate)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(reveal)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(cat)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(export-archive)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(changes)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(repo-id)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(whoami)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(verify-keys)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(list-keys)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(trust-permissions)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(error-codes)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(clean)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(completions)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(manpages)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(help)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
        esac
    ;;
esac
;;
        esac
    ;;
esac
}

(( $+functions[_git-veil_commands] )) ||
_git-veil_commands() {
    local commands; commands=(
'init:Initialize git-veil state (.git-veil/) in the current repository' \
'import:Import your X25519 private key into the git-veil key store' \
'export:Export an X25519 public key from the local key store' \
'forget:Remove a key from the local key store (destructive, local-only)' \
'trust:Pin this repository'\''s owner key on this machine from an exported pin-file' \
'export-pin:Export this repository'\''s pin for import on another machine' \
'fingerprint:Print the git-veil fingerprint of a labelled public key' \
'add-key:Add a collaborator'\''s X25519 public key to the keyring and re-sign it' \
'remove-key:Remove a collaborator from the keyring and re-sign it' \
'add-file:Track files and directories for encryption' \
'allow:Allow files and directories for encryption on this machine' \
'remove-file:Untrack files (deletes the sibling .secret unless --keep-ciphertext)' \
'list:List all tracked files' \
'hide:Encrypt named tracked files and directories to the keyring' \
'rotate:Re-encrypt every tracked ciphertext to the current keyring' \
'reveal:Decrypt named tracked files back to plaintext' \
'cat:Decrypt a single tracked file to stdout' \
'export-archive:Write the exact decrypted tar.gz archive of a tracked directory to a new path' \
'changes:Report where plaintext differs from the last hidden version' \
'repo-id:Show the repository ID derived from the git remote push URL' \
'whoami:Show the principal git-veil will use for you' \
'verify-keys:Verify the keyring signature against the pinned trusted key' \
'list-keys:List keyring keys after verifying the keyring signature' \
'trust-permissions:Acknowledge the key store'\''s current permissions as trusted' \
'error-codes:List every documented exit code with its name and meaning' \
'clean:Remove the .git-veil state directory (--yes required when data would be lost)' \
'completions:Emit a shell completion script for the given shell to stdout' \
'manpages:Write roff man pages (git-veil.1 plus one per subcommand) to a directory' \
'help:Print this message or the help of the given subcommand(s)' \
    )
    _describe -t commands 'git-veil commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__add-file_commands] )) ||
_git-veil__subcmd__add-file_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil add-file commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__add-key_commands] )) ||
_git-veil__subcmd__add-key_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil add-key commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__allow_commands] )) ||
_git-veil__subcmd__allow_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil allow commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__cat_commands] )) ||
_git-veil__subcmd__cat_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil cat commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__changes_commands] )) ||
_git-veil__subcmd__changes_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil changes commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__clean_commands] )) ||
_git-veil__subcmd__clean_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil clean commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__completions_commands] )) ||
_git-veil__subcmd__completions_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil completions commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__error-codes_commands] )) ||
_git-veil__subcmd__error-codes_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil error-codes commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__export_commands] )) ||
_git-veil__subcmd__export_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil export commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__export-archive_commands] )) ||
_git-veil__subcmd__export-archive_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil export-archive commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__export-pin_commands] )) ||
_git-veil__subcmd__export-pin_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil export-pin commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__fingerprint_commands] )) ||
_git-veil__subcmd__fingerprint_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil fingerprint commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__forget_commands] )) ||
_git-veil__subcmd__forget_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil forget commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__help_commands] )) ||
_git-veil__subcmd__help_commands() {
    local commands; commands=(
'init:Initialize git-veil state (.git-veil/) in the current repository' \
'import:Import your X25519 private key into the git-veil key store' \
'export:Export an X25519 public key from the local key store' \
'forget:Remove a key from the local key store (destructive, local-only)' \
'trust:Pin this repository'\''s owner key on this machine from an exported pin-file' \
'export-pin:Export this repository'\''s pin for import on another machine' \
'fingerprint:Print the git-veil fingerprint of a labelled public key' \
'add-key:Add a collaborator'\''s X25519 public key to the keyring and re-sign it' \
'remove-key:Remove a collaborator from the keyring and re-sign it' \
'add-file:Track files and directories for encryption' \
'allow:Allow files and directories for encryption on this machine' \
'remove-file:Untrack files (deletes the sibling .secret unless --keep-ciphertext)' \
'list:List all tracked files' \
'hide:Encrypt named tracked files and directories to the keyring' \
'rotate:Re-encrypt every tracked ciphertext to the current keyring' \
'reveal:Decrypt named tracked files back to plaintext' \
'cat:Decrypt a single tracked file to stdout' \
'export-archive:Write the exact decrypted tar.gz archive of a tracked directory to a new path' \
'changes:Report where plaintext differs from the last hidden version' \
'repo-id:Show the repository ID derived from the git remote push URL' \
'whoami:Show the principal git-veil will use for you' \
'verify-keys:Verify the keyring signature against the pinned trusted key' \
'list-keys:List keyring keys after verifying the keyring signature' \
'trust-permissions:Acknowledge the key store'\''s current permissions as trusted' \
'error-codes:List every documented exit code with its name and meaning' \
'clean:Remove the .git-veil state directory (--yes required when data would be lost)' \
'completions:Emit a shell completion script for the given shell to stdout' \
'manpages:Write roff man pages (git-veil.1 plus one per subcommand) to a directory' \
'help:Print this message or the help of the given subcommand(s)' \
    )
    _describe -t commands 'git-veil help commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__help__subcmd__add-file_commands] )) ||
_git-veil__subcmd__help__subcmd__add-file_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil help add-file commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__help__subcmd__add-key_commands] )) ||
_git-veil__subcmd__help__subcmd__add-key_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil help add-key commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__help__subcmd__allow_commands] )) ||
_git-veil__subcmd__help__subcmd__allow_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil help allow commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__help__subcmd__cat_commands] )) ||
_git-veil__subcmd__help__subcmd__cat_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil help cat commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__help__subcmd__changes_commands] )) ||
_git-veil__subcmd__help__subcmd__changes_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil help changes commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__help__subcmd__clean_commands] )) ||
_git-veil__subcmd__help__subcmd__clean_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil help clean commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__help__subcmd__completions_commands] )) ||
_git-veil__subcmd__help__subcmd__completions_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil help completions commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__help__subcmd__error-codes_commands] )) ||
_git-veil__subcmd__help__subcmd__error-codes_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil help error-codes commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__help__subcmd__export_commands] )) ||
_git-veil__subcmd__help__subcmd__export_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil help export commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__help__subcmd__export-archive_commands] )) ||
_git-veil__subcmd__help__subcmd__export-archive_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil help export-archive commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__help__subcmd__export-pin_commands] )) ||
_git-veil__subcmd__help__subcmd__export-pin_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil help export-pin commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__help__subcmd__fingerprint_commands] )) ||
_git-veil__subcmd__help__subcmd__fingerprint_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil help fingerprint commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__help__subcmd__forget_commands] )) ||
_git-veil__subcmd__help__subcmd__forget_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil help forget commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__help__subcmd__help_commands] )) ||
_git-veil__subcmd__help__subcmd__help_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil help help commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__help__subcmd__hide_commands] )) ||
_git-veil__subcmd__help__subcmd__hide_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil help hide commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__help__subcmd__import_commands] )) ||
_git-veil__subcmd__help__subcmd__import_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil help import commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__help__subcmd__init_commands] )) ||
_git-veil__subcmd__help__subcmd__init_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil help init commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__help__subcmd__list_commands] )) ||
_git-veil__subcmd__help__subcmd__list_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil help list commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__help__subcmd__list-keys_commands] )) ||
_git-veil__subcmd__help__subcmd__list-keys_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil help list-keys commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__help__subcmd__manpages_commands] )) ||
_git-veil__subcmd__help__subcmd__manpages_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil help manpages commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__help__subcmd__remove-file_commands] )) ||
_git-veil__subcmd__help__subcmd__remove-file_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil help remove-file commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__help__subcmd__remove-key_commands] )) ||
_git-veil__subcmd__help__subcmd__remove-key_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil help remove-key commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__help__subcmd__repo-id_commands] )) ||
_git-veil__subcmd__help__subcmd__repo-id_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil help repo-id commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__help__subcmd__reveal_commands] )) ||
_git-veil__subcmd__help__subcmd__reveal_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil help reveal commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__help__subcmd__rotate_commands] )) ||
_git-veil__subcmd__help__subcmd__rotate_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil help rotate commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__help__subcmd__trust_commands] )) ||
_git-veil__subcmd__help__subcmd__trust_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil help trust commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__help__subcmd__trust-permissions_commands] )) ||
_git-veil__subcmd__help__subcmd__trust-permissions_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil help trust-permissions commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__help__subcmd__verify-keys_commands] )) ||
_git-veil__subcmd__help__subcmd__verify-keys_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil help verify-keys commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__help__subcmd__whoami_commands] )) ||
_git-veil__subcmd__help__subcmd__whoami_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil help whoami commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__hide_commands] )) ||
_git-veil__subcmd__hide_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil hide commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__import_commands] )) ||
_git-veil__subcmd__import_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil import commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__init_commands] )) ||
_git-veil__subcmd__init_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil init commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__list_commands] )) ||
_git-veil__subcmd__list_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil list commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__list-keys_commands] )) ||
_git-veil__subcmd__list-keys_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil list-keys commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__manpages_commands] )) ||
_git-veil__subcmd__manpages_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil manpages commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__remove-file_commands] )) ||
_git-veil__subcmd__remove-file_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil remove-file commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__remove-key_commands] )) ||
_git-veil__subcmd__remove-key_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil remove-key commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__repo-id_commands] )) ||
_git-veil__subcmd__repo-id_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil repo-id commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__reveal_commands] )) ||
_git-veil__subcmd__reveal_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil reveal commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__rotate_commands] )) ||
_git-veil__subcmd__rotate_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil rotate commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__trust_commands] )) ||
_git-veil__subcmd__trust_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil trust commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__trust-permissions_commands] )) ||
_git-veil__subcmd__trust-permissions_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil trust-permissions commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__verify-keys_commands] )) ||
_git-veil__subcmd__verify-keys_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil verify-keys commands' commands "$@"
}
(( $+functions[_git-veil__subcmd__whoami_commands] )) ||
_git-veil__subcmd__whoami_commands() {
    local commands; commands=()
    _describe -t commands 'git-veil whoami commands' commands "$@"
}

if [ "$funcstack[1]" = "_git-veil" ]; then
    _git-veil "$@"
else
    compdef _git-veil git-veil
fi
