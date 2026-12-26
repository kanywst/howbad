<img src="./assets/logo.svg" align="right" width="120" alt="howbad logo" />

# howbad

> [!NOTE]
> howbad is archived and no longer maintained (2026-12-27). v0.6.1 is the last release. Agents keep moving their config files and providers keep changing their permission APIs, so its report will miss more over time. To check what a single key can do, use [`trufflehog analyze`](https://github.com/trufflesecurity/trufflehog).

**English** | [日本語](README.ja.md)

[![CI](https://github.com/kanywst/howbad/actions/workflows/ci.yml/badge.svg)](https://github.com/kanywst/howbad/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/kanywst/howbad.svg)](https://pkg.go.dev/github.com/kanywst/howbad)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

If a coding agent on your machine got prompt-injected right now, how bad would it be?

![howbad demo](assets/demo.gif)

Claude Code, Codex and Cursor run as you. Whatever your shell can reach, a hijacked agent can reach: the `gh` token in your keychain, the npm token that publishes your packages, the AWS profile you logged into this morning, the Slack token you pasted into an MCP config. `howbad` finds those credentials and asks each provider what they can actually do.

## Install

```bash
brew install kanywst/tap/howbad
```

```bash
go install github.com/kanywst/howbad@latest
```

Prebuilt binaries for macOS and Linux are on the [releases page](https://github.com/kanywst/howbad/releases), with SBOMs and cosign signatures.

## Use

```bash
howbad              # the report
howbad -v           # also low-severity reach and credentials that could not be checked
howbad --offline    # find credentials, make no network calls
howbad --json       # machine-readable
howbad --fail-on high   # exit 2 if anything high or critical is reachable
```

## How it works

```mermaid
flowchart LR
    A[env vars<br/>gh · npm · AWS · kube · gcloud<br/>MCP configs] --> B[find credentials]
    B --> C[ask the issuer,<br/>read-only]
    C --> D[rank what a hijacked<br/>agent could do]
```

1. **Find.** Every place a process running as you can pick up a credential.
2. **Ask.** Each credential is sent only to the provider that issued it, through read-only endpoints (`GET /user`, `whoami`, `sts:GetCallerIdentity`, Google Cloud `testIamPermissions`, Kubernetes `SelfSubjectAccessReview`).
3. **Rank.** Results become plain capabilities ("push code to 49 repos and rewrite their CI workflows") sorted by severity.

## What it checks

| Credential | Found in | Resolved to |
| --- | --- | --- |
| GitHub | `gh` CLI (hosts.yml or keychain), `$GITHUB_TOKEN`, MCP configs | repos you can push to, CI workflow access, org ownership, gists |
| npm | `~/.npmrc`, `./.npmrc`, `$NPM_TOKEN`, MCP configs | packages you maintain and their weekly downloads |
| Slack | MCP configs, env | message history, search, posting as you |
| AWS | `~/.aws/config`, `~/.aws/credentials`, env, MCP configs | identity, account, attached policies (or the SSO permission set) |
| Kubernetes | kubeconfig | cluster-admin, Secrets, exec, pod creation per context |
| GitLab | `$GITLAB_TOKEN` and other env, MCP configs (host from `GITLAB_HOST` / `GITLAB_API_URL`) | token scopes: push, CI/CD, registries, runners, Kubernetes agent, admin |
| Google Cloud | gcloud config, Application Default Credentials, `$GOOGLE_APPLICATION_CREDENTIALS` | per project: IAM admin, service account impersonation, Secret Manager, GKE credentials, running code, reading or deleting data |
| Stripe, OpenAI, Anthropic, Google API keys, Hugging Face, database URLs | env, MCP configs | recognized by format, not called |

Agent configs read: Claude Code, Codex, Cursor, Gemini CLI, Antigravity, VS Code, Zed, GitHub Copilot, Cline, Continue, OpenCode, Windsurf, Devin Desktop and Claude Desktop. VS Code, Zed and OpenCode files may carry comments and trailing commas; they are read as written. The report also flags agents set to run without asking (Claude Code `bypassPermissions` in user or managed settings, or started with `--dangerously-skip-permissions` as shown by an accepted warning or `CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS` in your shell, cleared by a managed `disableBypassPermissionsMode` and only annotated by a user-level one, which the agent could edit back; Codex `danger-full-access`; Zed `agent.tool_permissions.default: "allow"`). Claude Code managed settings and `managed-mcp.json` are read too.

## Safety

`howbad` handles your live credentials, so it is built to be boring with them.

- Secrets are never printed. Output shows a short SHA-256 fingerprint so you can tell two tokens apart.
- Nothing is sent anywhere except the provider that issued each credential. There is no telemetry.
- Every call is read-only. The only writes are Kubernetes self-review objects, which store nothing. Google refresh tokens and service account keys are first exchanged for a short-lived access token, which shows up in Google's audit logs.
- `--offline` makes no network calls at all. `--no-exec` skips anything that would run a helper (`gh auth token`, `gcloud auth print-access-token`, AWS `credential_process`, kubeconfig exec plugins).

Read [SECURITY.md](SECURITY.md) for the details and how to report a problem.

## Limits

- Fine-grained GitHub tokens, GitHub App tokens and npm tokens cannot report their own permissions. For those, `howbad` shows the account's access as an upper bound and marks it `inferred`. npm publishing also needs 2FA unless the token was created to bypass it, which the registry does not expose.
- AWS permissions come from attached policy names. Custom policies are not evaluated, and a role that cannot read its own policies falls back to its name.
- Google Cloud permissions come from `testIamPermissions` on each project the credential can list (up to 25), so roles inherited from folders, the organization or groups count. Workload identity federation (`external_account`) and impersonation configs are not exchanged and show as an inferred upper bound.
- Claude Code managed settings are read from the managed settings directory (`managed-settings.json`, `managed-settings.d/`, `managed-mcp.json`). Policies pushed through macOS configuration profiles or the Windows registry are not read.
- Remote MCP servers that use OAuth keep their tokens in the agent's own store (often the OS keychain), which `howbad` does not read.
- Configs inside the current directory (`.mcp.json`, `.npmrc`, `.vscode/mcp.json`, ...) are read, but a cloned repo cannot steer howbad: `${VAR}` in a repo's `.npmrc` is not expanded, and a token whose host also comes from a repo config is not sent anywhere.

## License

[Apache-2.0](LICENSE)
