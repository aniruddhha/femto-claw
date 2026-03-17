femto-claw (Step 21)

Dyn-free provider architecture:
- Removed all `dyn` / trait-object usage for LLM providers.
- Provider selection is runtime-configurable via an enum dispatch.

Changes:
- src/config.rs:
  - Added llm.provider (string). Currently supported: "anthropic".
- src/llm/mod.rs:
  - Defines LlmProviderImpl enum and async dispatch method generate_proposal().
  - No trait objects and no `dyn` anywhere.
- src/llm/providers/anthropic.rs:
  - Provider exposes an inherent async generate_proposal() method.
- src/main.rs:
  - Builds provider via cfg.llm.provider and uses enum dispatch.

Notes:
- Adding new providers later means adding a new enum variant and a match arm (still no dyn).
