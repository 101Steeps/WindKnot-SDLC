# Security

Use this alpha for admitted, non-sensitive tasks on a trusted local development machine. Review the effective OpenCode configuration, including inherited settings. The project profile, typed tools, admission rules and Docker isolation are distinct controls with different responsibilities. OpenCode permissions do not secure the host or substitute for admission and execution isolation.

The acceptance runner copies an exact snapshot into a network-disabled, resource-limited container with no host mounts. Docker Desktop, the image, the trusted evaluator, the local Ollama server and the host remain in the trust boundary. This is not a general sandbox for adversarial workloads.

Keep `.local/`, session exports, consumer registrations and local overrides private. Never attach credentials or raw receipts to an issue. Once the repository enables GitHub private vulnerability reporting, use **Security → Report a vulnerability**. Until then, obtain a private maintainer contact before sending sensitive details.
