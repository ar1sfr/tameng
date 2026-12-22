# Tameng

Tameng ("shield" in Indonesian) is a local, privacy-first security scanner for software projects. It starts with Java/Maven projects and checks for:

- vulnerable dependencies;
- malicious or suspicious packages and insecure repository configuration;
- leaked secrets, including in git history;
- weaknesses in your own source code.

Everything runs on your machine. No project data leaves it, except through an optional, opt-in AI feature.

**Status: pre-alpha.** So far, `tameng scan` finds one kind of secret (AWS access key IDs) and says that the other checks are missing. Development follows a spec-driven process. See [`docs/`](docs/):

- [Requirements specification](docs/spec/tameng-v1-spec.md)
- [Implementation plan](docs/plan/tameng-v1-plan.md)
- [Architecture decision records](docs/adr/)

## Licence

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
