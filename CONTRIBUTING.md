# Contributing

Start with a GitHub issue describing the behaviour, admitted scope and acceptance criteria. Work on a short-lived branch from `main`, prefer synthetic data, and submit a pull request with the requirement, exact changes, authorship, commands and results. Use local inference for admitted implementation and test work when practical. Explain any escalation and its authority.

Run `python -B -m unittest discover -s tests`. Work affecting acceptance should include relevant offline evidence and, when appropriate, an expected baseline failure. Report executable checks, independent review and integration separately. The author cannot provide independent approval. Maintainers integrate reviewed changes deliberately and use semantic versioning and release tags.

For public updates, keep one shared source baseline and externalise private registrations, receipts and model logs. Start with a reviewed allowlisted export, compare its exact hashes and changes against the preceding public baseline, then review and publish only the approved public diff. Do not merge private histories into the public branch.
