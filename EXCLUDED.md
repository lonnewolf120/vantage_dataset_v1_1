# Items not in this package, and why

- Prompt-injection and AI-class attack scripts and configs (prompt_injection*, ratelimit_bypass_aichat,
  benign_chat_control scripts, promptinjection_*, ai_attack_extended_matrix). The `ai_attack` class is not
  part of this release (D-005).
- (Resolved) The scrubber sources now read credential strings from an external file; see PIPELINE.md.
- Figure, docx and diagram builders (13 to 16). They build paper artifacts, not the data.
- Tool stdout logs (artifacts/logs). Excluded by the frozen de-identification spec, which lists them as
  internal and containing addresses. Needed to re-run the outcome audit (scripts/17_outcome_audit.py).
- Repository-root notes with live addresses or plaintext credentials. Never deposited.
