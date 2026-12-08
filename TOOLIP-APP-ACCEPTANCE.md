# Toolip App acceptance fixture

This isolated playground PR intentionally contains the vulnerable npm dependency `minimist@1.2.5` to verify advisory evidence and review lifecycle behavior. Toolip must inspect immutable Git objects and must not install dependencies or execute repository scripts.

This note is synthetic acceptance data; it is not application code.

## Re-run marker

This paragraph exists only to trigger a fresh `pull_request.synchronize` delivery during the controlled runtime acceptance run. It does not change application code or dependency resolution.
