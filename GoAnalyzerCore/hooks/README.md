# `GoAnalyzer` Hooks

- `FixFuncDeclarationRunner`: looks through each function and change its
  type declaration.
- `FixGoStringRunner`: looks for `string` assignments and fixes string literal definitions there.

# `decl_config.json`

Adds `C` definitions to `cdecl` field to assign types to known `Go` functions.

# Future implementations

- [ ] Adds `godecl` support into `decl_config.json` so that we can automatically add known Go functions.

