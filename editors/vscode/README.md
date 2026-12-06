# ACTIVE for VS Code (also: Cursor, VSCodium, Positron)

One vsix serves every VS Code-compatible editor. Syntax highlighting
(TextMate), bracket/comment configuration, and the full `active-lsp`
language server (hover, go-to-definition, completions, diagnostics,
inlay hints, code actions) over stdio.

**Active is the configuration language that refuses to lie.** What you
write is what runs. Units have dimensions; secrets have taint; budgets
always hold.

## Install

The extension is a thin client over two native binaries: `active-lsp`
(the language server) and `active` (the CLI used by the status bar and
the tooling commands). **The vsix does not bundle them**, and installing
the extension does not install them.

1. Get the binaries: download the release archives from the
   [GitHub releases](https://github.com/Active-Official/active/releases),
   or build them with `cargo install active-cli active-lsp` (a Rust
   toolchain is needed only for this step).
2. Install the vsix: `code --install-extension active-lang-<version>.vsix`
   (`cursor --install-extension …` / VSCodium equivalent).
3. If the binaries are not on `PATH`, set `active.languageServer.path` and
   `active.cli.path` to their absolute paths and reload the window.

A missing binary produces a named error that states the setting and the
install command; it never fails silently.

## Settings

- `active.languageServer.path` (default `"active-lsp"`): PATH lookup by
  default; point at an absolute binary elsewhere (for example next to a
  release archive). Changing it asks for a window reload (the server
  restarts).
- `active.cli.path` (default `"active"`): the CLI used by the status bar
  and the tooling commands (check, inspect, graph, repair, capability).

## Requirements

`active-lsp` and `active`, on `PATH` or configured above. No bundled
server: the extension never downloads binaries, so the supply chain stays
auditable.
