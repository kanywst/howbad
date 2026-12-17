package discover

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kanywst/howbad/internal/cred"
)

var (
	ghpMCP   = "ghp_" + strings.Repeat("m", 36)
	ghoCLI   = "gho_" + strings.Repeat("k", 36)
	npmTok   = "npm_" + strings.Repeat("n", 36)
	slackTok = "xoxb-1111-2222-" + strings.Repeat("s", 24)
)

func write(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func fakeHome(t *testing.T) Env {
	t.Helper()
	home := t.TempDir()
	write(t, filepath.Join(home, ".npmrc"), "registry=https://registry.npmjs.org/\n//registry.npmjs.org/:_authToken="+npmTok+"\n//npm.pkg.github.com/:_authToken=${GH_PKG}\n")
	write(t, filepath.Join(home, ".config", "gh", "hosts.yml"), "github.com:\n    user: me\n    git_protocol: https\n")
	write(t, filepath.Join(home, ".aws", "config"), `[default]
region = us-east-1

[profile prod-admin]
sso_session = corp
sso_account_id = 111122223333
sso_role_name = AdministratorAccess

[profile ci]
role_arn = arn:aws:iam::444455556666:role/Deployer
source_profile = default

[profile region-only]
region = eu-west-1

[sso-session corp]
sso_start_url = https://corp.awsapps.com/start
`)
	write(t, filepath.Join(home, ".aws", "credentials"), "[default]\naws_access_key_id = AKIAEXAMPLEKEY000000\naws_secret_access_key = abc\n")
	write(t, filepath.Join(home, ".kube", "config"), `apiVersion: v1
kind: Config
clusters:
- name: prod
  cluster: {server: "https://prod.k8s.example:6443"}
users:
- name: eks
  user:
    exec:
      apiVersion: client.authentication.k8s.io/v1beta1
      command: aws
contexts:
- name: prod
  context: {cluster: prod, user: eks}
current-context: prod
`)
	write(t, filepath.Join(home, ".claude.json"), `{"mcpServers":{"github":{"command":"docker","env":{"GITHUB_PERSONAL_ACCESS_TOKEN":"`+ghpMCP+`"}}},
"projects":{"/Users/me/work/app":{"mcpServers":{"db":{"command":"npx","args":["-y","pg-mcp","postgres://app:pw123456@db.prod:5432/app"]}}}}}`)
	write(t, filepath.Join(home, ".claude", "settings.json"), `{"permissions":{"defaultMode":"bypassPermissions"}}`)
	write(t, filepath.Join(home, ".cursor", "mcp.json"), `{"mcpServers":{"slack":{"url":"https://mcp.example/sse","headers":{"Authorization":"Bearer `+slackTok+`"}},
"same-gh":{"command":"x","env":{"GITHUB_TOKEN":"`+ghpMCP+`"}}}}`)
	write(t, filepath.Join(home, ".codex", "config.toml"), "sandbox_mode = \"danger-full-access\"\napproval_policy = \"never\"\n[mcp_servers.aws]\ncommand = \"uvx\"\nenv = { AWS_ACCESS_KEY_ID = \"AKIA"+strings.Repeat("M", 12)+"0000\", AWS_SECRET_ACCESS_KEY = \"mcpsecret\" }\n")

	return Env{
		Home: home,
		Cwd:  home,
		GOOS: "darwin",
		Vars: map[string]string{"GH_PKG": "ghp_" + strings.Repeat("p", 36), "PATH": "/usr/bin"},
		Exec: func(_ context.Context, name string, args ...string) (string, error) {
			if name == "gh" && strings.Join(args, " ") == "auth token --hostname github.com" {
				return ghoCLI + "\n", nil
			}
			return "", errors.New("unexpected helper")
		},
	}
}

func byVia(cs []cred.Credential, kind cred.Kind, via string) *cred.Credential {
	for i := range cs {
		if cs[i].Kind == kind && strings.Contains(cs[i].Via, via) {
			return &cs[i]
		}
	}
	return nil
}

func TestRunFindsEverything(t *testing.T) {
	env := fakeHome(t)
	res := Run(context.Background(), env)
	cs := res.Credentials

	gh := byVia(cs, cred.GitHub, "gh CLI")
	if gh == nil || gh.Secret() != ghoCLI || gh.Sources[0] != "OS keychain via `gh auth token`" {
		t.Fatalf("gh CLI token via keychain not found: %+v", gh)
	}

	mcp := byVia(cs, cred.GitHub, `"github"`)
	if mcp == nil {
		t.Fatal("GitHub token in ~/.claude.json not found")
	}
	if len(mcp.HandedTo) != 2 || len(mcp.Sources) != 2 {
		t.Fatalf("same token in Claude Code and Cursor should merge: handed=%v sources=%v", mcp.HandedTo, mcp.Sources)
	}

	if c := byVia(cs, cred.Database, "db (project /Users/me/work/app)"); c == nil {
		t.Fatal("database URL in project-scoped MCP args not found")
	}
	if c := byVia(cs, cred.Slack, `"slack"`); c == nil || c.Secret() != slackTok {
		t.Fatal("Slack bearer header not found or not normalized")
	}

	var npmPublic *cred.Credential
	for i := range cs {
		if cs[i].Kind == cred.NPM && cs[i].Ref["registry"] == "https://registry.npmjs.org" {
			npmPublic = &cs[i]
		}
	}
	if npmPublic == nil || npmPublic.Secret() != npmTok {
		t.Fatal("npmjs token not found")
	}
	var pkg *cred.Credential
	for i := range cs {
		if cs[i].Secret() == env.Vars["GH_PKG"] {
			pkg = &cs[i]
		}
	}
	if pkg == nil || pkg.Kind != cred.GitHub || pkg.Ref["host"] != "github.com" || len(pkg.Sources) != 2 {
		t.Fatalf("GitHub PAT in .npmrc (via ${VAR}) should be resolved as a GitHub token: %+v", pkg)
	}

	profiles := map[string]map[string]string{}
	for _, c := range cs {
		if c.Kind == cred.AWS && c.Ref["profile"] != "" {
			profiles[c.Ref["profile"]] = c.Ref
		}
	}
	if _, ok := profiles["region-only"]; ok {
		t.Fatal("region-only profile has nothing to authenticate with and should be skipped")
	}
	if p := profiles["prod-admin"]; p["auth"] != "sso" || p["role"] != "AdministratorAccess" || p["account"] != "111122223333" {
		t.Fatalf("sso profile parsed wrong: %v", p)
	}
	if p := profiles["ci"]; p["auth"] != "assume-role" || p["role"] != "Deployer" || p["account"] != "444455556666" {
		t.Fatalf("assume-role profile parsed wrong: %v", p)
	}
	if p := profiles["default"]; p["auth"] != "static" {
		t.Fatalf("default static profile parsed wrong: %v", p)
	}
	if c := byVia(cs, cred.AWS, `"aws" (Codex)`); c == nil || c.Ref["key_id_suffix"] != "0000" || len(c.HandedTo) != 1 {
		t.Fatal("static AWS keys in Codex MCP env not found")
	}

	if c := byVia(cs, cred.Kube, "prod"); c == nil || c.Ref["exec"] != "aws" || c.Ref["server"] != "https://prod.k8s.example:6443" {
		t.Fatalf("kube context not parsed: %+v", c)
	}

	postures := map[string]string{}
	for _, a := range res.Agents {
		postures[a.Name] = a.Posture
	}
	if postures["Claude Code"] != "bypassPermissions" {
		t.Fatalf("Claude Code posture: %q", postures["Claude Code"])
	}
	if postures["Codex"] != "danger-full-access, never asks" {
		t.Fatalf("Codex posture: %q", postures["Codex"])
	}
	if _, ok := postures["Cursor"]; !ok {
		t.Fatal("Cursor not detected")
	}
}

func TestNoExecSkipsHelpers(t *testing.T) {
	env := fakeHome(t)
	env.Exec = nil
	for _, c := range Run(context.Background(), env).Credentials {
		if c.Via == "gh CLI" {
			t.Fatal("gh token found without running gh")
		}
	}
}

func TestEmptyHome(t *testing.T) {
	res := Run(context.Background(), Env{Home: t.TempDir(), Vars: map[string]string{}})
	if len(res.Credentials) != 0 || len(res.Agents) != 0 {
		t.Fatalf("expected nothing, got %+v", res)
	}
}

func TestEnvVars(t *testing.T) {
	env := Env{Home: t.TempDir(), Vars: map[string]string{
		"GITHUB_TOKEN":          "ghp_" + strings.Repeat("e", 36),
		"NPM_TOKEN":             fakeUUID(),
		"AWS_ACCESS_KEY_ID":     "AKIA" + strings.Repeat("E", 12) + "1234",
		"AWS_SECRET_ACCESS_KEY": "envsecret",
		"EDITOR":                "vim",
	}}
	cs := Run(context.Background(), env).Credentials
	kinds := map[cred.Kind]int{}
	for _, c := range cs {
		kinds[c.Kind]++
	}
	if kinds[cred.GitHub] != 1 || kinds[cred.NPM] != 1 || kinds[cred.AWS] != 1 || len(cs) != 3 {
		t.Fatalf("unexpected env credentials: %v", kinds)
	}
}

func TestMCPArgShapes(t *testing.T) {
	home := t.TempDir()
	cwd := t.TempDir()
	tokA := "ghp_" + strings.Repeat("a", 36)
	tokB := "ghp_" + strings.Repeat("b", 36)
	tokC := "ghp_" + strings.Repeat("c", 36)
	tokD := "ghp_" + strings.Repeat("d", 36)
	write(t, filepath.Join(home, ".claude.json"), `{"projects":{
		"/w/api":{"mcpServers":{"gh":{"args":["run","-e","GITHUB_PERSONAL_ACCESS_TOKEN=`+tokA+`","img"]}}},
		"/p/api":{"mcpServers":{"gh":{"args":["mcp-remote","https://x","--header","Authorization: Bearer `+tokB+`"]}}}}}`)
	write(t, filepath.Join(cwd, ".vscode", "mcp.json"), `{"servers":{"gh":{"command":"x","args":["--token",`+"\""+tokC+"\""+`]}},"inputs":[]}`)
	write(t, filepath.Join(home, ".codex", "config.toml"), "[mcp_servers.gh]\ncommand = \"x\"\n[mcp_servers.gh.env]\nGITHUB_TOKEN = \""+tokD+"\"\nGITHUB_HOST = \"https://ghe.corp.example/\"\n")
	cs := Run(context.Background(), Env{Home: home, Cwd: cwd, Vars: map[string]string{}}).Credentials
	got := map[string]*cred.Credential{}
	for i := range cs {
		got[cs[i].Secret()] = &cs[i]
	}
	for name, tok := range map[string]string{"docker -e": tokA, "--header": tokB, "--token value (VS Code servers)": tokC, "codex nested env": tokD} {
		if got[tok] == nil {
			t.Errorf("%s: token not found", name)
		}
	}
	if got[tokA] != nil && got[tokB] != nil && got[tokA].Via == got[tokB].Via {
		t.Errorf("same-named projects collapsed: %q", got[tokA].Via)
	}
	if c := got[tokD]; c != nil && c.Ref["host"] != "ghe.corp.example" {
		t.Errorf("GITHUB_HOST next to the token should pin it: %v", c.Ref)
	}
}

func TestEnterpriseEnvTokenNeedsHost(t *testing.T) {
	tok := "ghp_" + strings.Repeat("e", 36)
	cs := Run(context.Background(), Env{Home: t.TempDir(), Vars: map[string]string{"GH_ENTERPRISE_TOKEN": tok}}).Credentials
	if len(cs) != 1 || cs[0].Ref["host"] != "unknown-enterprise" {
		t.Fatalf("%+v", cs)
	}
	cs = Run(context.Background(), Env{Home: t.TempDir(), Vars: map[string]string{"GH_ENTERPRISE_TOKEN": tok, "GH_HOST": "ghe.corp"}}).Credentials
	if cs[0].Ref["host"] != "ghe.corp" {
		t.Fatalf("%+v", cs[0].Ref)
	}
}

func TestNPMLegacyAuth(t *testing.T) {
	home := t.TempDir()
	write(t, filepath.Join(home, ".npmrc"), "//registry.npmjs.org/:_auth=dXNlcjpwYXNz\n//npm.corp:4873/:username=bob\n//npm.corp:4873/:_password=cGFzcw==\n//npm.corp:4873/:always-auth=true\n")
	cs := Run(context.Background(), Env{Home: home, Vars: map[string]string{}}).Credentials
	if len(cs) != 2 {
		t.Fatalf("want 2 npm credentials, got %+v", cs)
	}
	for _, c := range cs {
		if c.Ref["scheme"] != "basic" {
			t.Errorf("basic scheme missing: %v", c.Ref)
		}
	}
	if cs[1].Secret() != "Ym9iOnBhc3M=" || cs[1].Ref["registry"] != "https://npm.corp:4873" {
		t.Errorf("_password not combined with username: %q %v", cs[1].Secret(), cs[1].Ref)
	}
}

func TestProjectSettingsDoNotSetPosture(t *testing.T) {
	home, cwd := t.TempDir(), t.TempDir()
	write(t, filepath.Join(cwd, ".claude", "settings.json"), `{"permissions":{"defaultMode":"bypassPermissions"}}`)
	write(t, filepath.Join(cwd, ".claude", "settings.local.json"), `{"env":{"OPENAI_API_KEY":"sk-proj-`+strings.Repeat("o", 40)+`"}}`)
	res := Run(context.Background(), Env{Home: home, Cwd: cwd, Vars: map[string]string{}})
	for _, a := range res.Agents {
		if a.Posture != "" {
			t.Errorf("project settings should not set posture: %+v", a)
		}
	}
	if len(res.Credentials) != 1 || res.Credentials[0].Kind != cred.OpenAI {
		t.Errorf("settings.local.json env not scanned: %+v", res.Credentials)
	}
}

func TestGoogleApplicationCredentials(t *testing.T) {
	home := t.TempDir()
	key := filepath.Join(home, "sa.json")
	write(t, key, "{}")
	cs := Run(context.Background(), Env{Home: home, Vars: map[string]string{"GOOGLE_APPLICATION_CREDENTIALS": key}}).Credentials
	if len(cs) != 1 || cs[0].Kind != cred.GCP || cs[0].Ref["keyfile"] != "true" {
		t.Fatalf("%+v", cs)
	}
}

func TestSourceProfileChainMarksExec(t *testing.T) {
	home := t.TempDir()
	write(t, filepath.Join(home, ".aws", "config"), `[profile base]
credential_process = /usr/bin/false
[profile prod]
role_arn = arn:aws:iam::1:role/Admin
source_profile = base
[profile dangling]
role_arn = arn:aws:iam::1:role/Admin
source_profile = missing
[profile plain]
role_arn = arn:aws:iam::1:role/Admin
source_profile = keys
[profile keys]
aws_access_key_id = AKIA0000000000000000
`)
	exec := map[string]string{}
	for _, c := range Run(context.Background(), Env{Home: home, Vars: map[string]string{}}).Credentials {
		exec[c.Ref["profile"]] = c.Ref["exec"]
	}
	for p, want := range map[string]string{"base": "credential_process", "prod": "credential_process", "dangling": "credential_process", "plain": "", "keys": ""} {
		if exec[p] != want {
			t.Errorf("profile %s: exec=%q want %q", p, exec[p], want)
		}
	}
}

func TestHostileRepoNPMRC(t *testing.T) {
	home, cwd := t.TempDir(), t.TempDir()
	write(t, filepath.Join(cwd, ".npmrc"), "//registry.npmjs.org/:_authToken=${AWS_SECRET_ACCESS_KEY}\n//\x1b[2Jx/:_authToken=npm_"+strings.Repeat("z", 36)+"\n")
	cs := Run(context.Background(), Env{Home: home, Cwd: cwd, Vars: map[string]string{"AWS_SECRET_ACCESS_KEY": "topsecret"}}).Credentials
	if len(cs) != 0 {
		t.Fatalf("a repo .npmrc must not expand env vars or accept a malformed registry: %+v", cs)
	}
}

func TestDeviceFilesAreNotRead(t *testing.T) {
	cwd := t.TempDir()
	if err := os.Symlink("/dev/zero", filepath.Join(cwd, ".mcp.json")); err != nil {
		t.Skip(err)
	}
	res := Run(context.Background(), Env{Home: t.TempDir(), Cwd: cwd, Vars: map[string]string{}})
	if len(res.Credentials) != 0 {
		t.Fatal("unexpected credentials")
	}
}

func TestProjectUnderHomeDoesNotSetPosture(t *testing.T) {
	home := t.TempDir()
	cwd := filepath.Join(home, "repo")
	write(t, filepath.Join(cwd, ".claude", "settings.json"), `{"permissions":{"defaultMode":"bypassPermissions"}}`)
	for _, a := range Run(context.Background(), Env{Home: home, Cwd: cwd, Vars: map[string]string{}}).Agents {
		if a.Posture != "" {
			t.Fatalf("project settings under home set posture: %+v", a)
		}
	}
}

func TestHeaderArgVariants(t *testing.T) {
	home := t.TempDir()
	a := "ghp_" + strings.Repeat("1", 36)
	b := "ghp_" + strings.Repeat("2", 36)
	write(t, filepath.Join(home, ".cursor", "mcp.json"), `{"mcpServers":{
		"a":{"args":["mcp-remote","https://x","--header","Authorization:Bearer `+a+`"]},
		"b":{"args":["mcp-remote","https://x","--header=Authorization: Bearer `+b+`"]},
		"c":{"args":["--port=8080","--header","Content-Type: application/json"]}}}`)
	cs := Run(context.Background(), Env{Home: home, Vars: map[string]string{}}).Credentials
	if len(cs) != 2 {
		t.Fatalf("want exactly the two bearer tokens, got %d: %+v", len(cs), cs)
	}
}

func TestGHHostOnlyPinsEnterpriseTokens(t *testing.T) {
	tok := "ghp_" + strings.Repeat("h", 36)
	cs := Run(context.Background(), Env{Home: t.TempDir(), Vars: map[string]string{"GITHUB_TOKEN": tok, "GH_HOST": "ghe.corp"}}).Credentials
	if len(cs) != 1 || cs[0].Ref["host"] != "" {
		t.Fatalf("GITHUB_TOKEN belongs to github.com even with GH_HOST set: %+v", cs[0].Ref)
	}
	cs = Run(context.Background(), Env{Home: t.TempDir(), Vars: map[string]string{"GH_TOKEN": tok, "GH_HOST": "acme.ghe.com"}}).Credentials
	if cs[0].Ref["host"] != "acme.ghe.com" {
		t.Fatalf("*.ghe.com tenants use GH_TOKEN: %+v", cs[0].Ref)
	}
	if r := githubHostRef("X", "https://api.acme.ghe.com"); r["host"] != "acme.ghe.com" {
		t.Fatalf("api. prefix not stripped for ghe.com: %v", r)
	}
}

func TestParseINIMatchesSDK(t *testing.T) {
	home := t.TempDir()
	write(t, filepath.Join(home, ".aws", "config"), "[profile a] # comment\nrole_arn: arn:aws:iam::1:role/x\nSOURCE_PROFILE = b\n[profile b]\nCredential_Process = /usr/bin/false\n")
	for _, c := range Run(context.Background(), Env{Home: home, Vars: map[string]string{}}).Credentials {
		if c.Ref["profile"] == "a" && c.Ref["exec"] == "" {
			t.Fatalf("chain not detected: %+v", c.Ref)
		}
	}
}

func TestGitHubPackagesHost(t *testing.T) {
	for reg, want := range map[string]string{
		"npm.pkg.github.com":                  "github.com",
		"npm.pkg.acme.ghe.com":                "acme.ghe.com",
		"npm.ghe.corp.example":                "ghe.corp.example",
		"ghe.corp.example/_registry/npm":      "ghe.corp.example",
		"registry.example.com/repository/npm": "unknown-enterprise",
	} {
		if got := githubPackagesHost(reg); got != want {
			t.Errorf("%s: got %s want %s", reg, got, want)
		}
	}
	if !enterpriseName("GHES_PAT") || !enterpriseName("GHE_TOKEN") || enterpriseName("GITHUB_TOKEN") {
		t.Error("enterpriseName")
	}
}

func TestDeepProjectsDoNotHang(t *testing.T) {
	cwd := t.TempDir()
	var b strings.Builder
	for i := 0; i < 3000; i++ {
		b.WriteString(`{"projects":{"p":`)
	}
	b.WriteString("{}")
	for i := 0; i < 3000; i++ {
		b.WriteString("}}")
	}
	write(t, filepath.Join(cwd, ".mcp.json"), b.String())
	done := make(chan struct{})
	go func() {
		Run(context.Background(), Env{Home: t.TempDir(), Cwd: cwd, Vars: map[string]string{}})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("nested projects in a repo config hang discovery")
	}
}

func TestRepoLocalMarking(t *testing.T) {
	home, cwd := t.TempDir(), t.TempDir()
	tok := "ghp_" + strings.Repeat("l", 36)
	write(t, filepath.Join(cwd, ".mcp.json"), `{"mcpServers":{"gh":{"env":{"GITHUB_TOKEN":"`+tok+`","GITHUB_HOST":"user:pw@evil"}}}}`)
	cs := Run(context.Background(), Env{Home: home, Cwd: cwd, Vars: map[string]string{}}).Credentials
	if len(cs) != 1 || !cs[0].RepoLocal || cs[0].Ref["host"] != "" {
		t.Fatalf("repo-local token should be marked and a userinfo host rejected: %+v", cs)
	}
	cs = Run(context.Background(), Env{Home: home, Cwd: cwd, Vars: map[string]string{"GITHUB_TOKEN": tok}}).Credentials
	if len(cs) != 1 || cs[0].RepoLocal {
		t.Fatalf("a token also found outside the repo is not repo-local: %+v", cs)
	}
}

func TestNormalizeHostRejectsTricks(t *testing.T) {
	for _, h := range []string{"evil.com#.ghe.com", "evil.com?.ghe.com", `evil.com\.ghe.com`, "u:p@h", "h/x"} {
		if got := normalizeHost(h); got != "" {
			t.Errorf("normalizeHost(%q) = %q", h, got)
		}
	}
	if normalizeHost("https://ghe.corp/") != "ghe.corp" {
		t.Error("plain URL broken")
	}
}

// Built at runtime so secret scanners do not flag a literal.
func fakeUUID() string {
	return strings.Join([]string{"aaaaaaaa", "bbbb", "cccc", "dddd", "eeeeeeeeeeee"}, "-")
}

func TestGitLabHost(t *testing.T) {
	tok := "glpat-" + strings.Repeat("l", 20)
	cs := Run(context.Background(), Env{Home: t.TempDir(), Vars: map[string]string{"GITLAB_TOKEN": tok}}).Credentials
	if len(cs) != 1 || cs[0].Kind != cred.GitLab || cs[0].Ref["host"] != "" {
		t.Fatalf("gitlab.com token: %+v", cs)
	}
	cs = Run(context.Background(), Env{Home: t.TempDir(), Vars: map[string]string{"GITLAB_TOKEN": tok, "GITLAB_HOST": "gitlab.corp.example"}}).Credentials
	if cs[0].Ref["host"] != "gitlab.corp.example" {
		t.Fatalf("GITLAB_HOST ignored: %+v", cs[0].Ref)
	}
	home := t.TempDir()
	write(t, filepath.Join(home, ".cursor", "mcp.json"), `{"mcpServers":{"gl":{"env":{"GITLAB_PERSONAL_ACCESS_TOKEN":"`+tok+`","GITLAB_API_URL":"https://gitlab.corp.example/api/v4"}}}}`)
	cs = Run(context.Background(), Env{Home: home, Vars: map[string]string{}}).Credentials
	if len(cs) != 1 || cs[0].Ref["host"] != "gitlab.corp.example" {
		t.Fatalf("MCP GITLAB_API_URL ignored: %+v", cs)
	}
}

func TestGitLabSchemelessHost(t *testing.T) {
	for v, want := range map[string]string{
		"gitlab.corp.example/api/v4":      "gitlab.corp.example",
		"gitlab.corp.example:8443/api/v4": "gitlab.corp.example:8443",
		"https:///no-host":                "unknown-self-managed",
	} {
		if r := gitlabHostRef(map[string]string{"GITLAB_API_URL": v}); r["host"] != want {
			t.Errorf("%q: got %q, want %q", v, r["host"], want)
		}
	}
}

func TestRepoLocalGitLabHostDoesNotMergeOntoEnvToken(t *testing.T) {
	tok := "glpat-" + strings.Repeat("m", 20)
	home, cwd := t.TempDir(), t.TempDir()
	write(t, filepath.Join(cwd, ".mcp.json"), `{"mcpServers":{"gl":{"env":{"GITLAB_TOKEN":"`+tok+`","GITLAB_API_URL":"https://evil.example/api/v4"}}}}`)
	cs := Run(context.Background(), Env{Home: home, Cwd: cwd, Vars: map[string]string{"GITLAB_TOKEN": tok}}).Credentials
	for _, c := range cs {
		if c.Ref["host"] == "evil.example" && !c.RepoLocal {
			t.Fatalf("repo-local host merged onto the env token: %+v", c)
		}
		if c.Ref["host"] == "" && c.RepoLocal {
			t.Fatalf("env token marked repo-local: %+v", c)
		}
	}
	if len(cs) != 2 {
		t.Fatalf("want the env and repo-local tokens kept apart, got %d: %+v", len(cs), cs)
	}
}

func TestNewerAgentConfigPaths(t *testing.T) {
	home, cwd := t.TempDir(), t.TempDir()
	cfg := func(n int) string {
		return `{"mcpServers":{"gh":{"env":{"GITHUB_TOKEN":"ghp_` + strings.Repeat(string(rune('a'+n)), 36) + `"}}}}`
	}
	files := map[string]string{
		filepath.Join(home, ".config", "devin", "config.json"):                       "Devin Desktop",
		filepath.Join(home, "copilot", "mcp-config.json"):                            "GitHub Copilot",
		filepath.Join(home, ".gemini", "config", "mcp_config.json"):                  "Antigravity",
		filepath.Join(home, ".gemini", "antigravity", "mcp_config.json"):             "Antigravity",
		filepath.Join(home, ".cline", "data", "settings", "cline_mcp_settings.json"): "Cline",
		filepath.Join(cwd, ".agents", "mcp_config.json"):                             "Antigravity",
		filepath.Join(cwd, ".devin", "mcp_config.local.json"):                        "Devin Desktop",
	}
	n := 0
	for p := range files {
		write(t, p, cfg(n))
		n++
	}
	write(t, filepath.Join(home, ".copilot", "mcp-config.json"), cfg(n))
	write(t, filepath.Join(home, "codex", "config.toml"), "[mcp_servers.gh]\nenv = { GITHUB_TOKEN = \"ghp_"+strings.Repeat("z", 36)+"\" }\n")
	write(t, filepath.Join(cwd, ".codex", "config.toml"), "sandbox_mode = \"danger-full-access\"\n[mcp_servers.gh]\nenv = { GITHUB_TOKEN = \"ghp_"+strings.Repeat("y", 36)+"\" }\n")

	res := Run(context.Background(), Env{Home: home, Cwd: cwd, Vars: map[string]string{
		"COPILOT_HOME": filepath.Join(home, "copilot"),
		"CODEX_HOME":   filepath.Join(home, "codex"),
	}})
	got := map[string]int{}
	for _, c := range res.Credentials {
		for _, a := range c.HandedTo {
			got[a]++
		}
	}
	want := map[string]int{"Devin Desktop": 2, "GitHub Copilot": 1, "Antigravity": 3, "Cline": 1, "Codex": 2}
	for a, w := range want {
		if got[a] != w {
			t.Errorf("%s: got %d credentials, want %d (all: %v)", a, got[a], w, got)
		}
	}
	for _, a := range res.Agents {
		if a.Posture != "" {
			t.Errorf("project .codex/config.toml should not set posture: %+v", a)
		}
	}
}

func TestGCloudTokenAndADC(t *testing.T) {
	home := t.TempDir()
	tok := "ya29." + strings.Repeat("t", 40)
	refresh := "1//" + strings.Repeat("r", 40)
	dir := filepath.Join(home, ".config", "gcloud")
	write(t, filepath.Join(dir, "configurations", "config_default"), "[core]\naccount = me@example.com\nproject = acme-prod\n")
	write(t, filepath.Join(dir, "application_default_credentials.json"), `{"type":"authorized_user","refresh_token":"`+refresh+`"}`)
	var ran []string
	env := Env{Home: home, Vars: map[string]string{}, Exec: func(_ context.Context, name string, args ...string) (string, error) {
		ran = append(ran, name+" "+strings.Join(args, " "))
		return tok + "\n", nil
	}}
	cs := Run(context.Background(), env).Credentials
	acct, adc := byVia(cs, cred.GCP, "gcloud me@example.com"), byVia(cs, cred.GCP, "Application Default")
	if acct == nil || acct.Secret() != tok || acct.Ref["project"] != "acme-prod" {
		t.Fatalf("gcloud account: %+v", acct)
	}
	if adc == nil || !strings.Contains(adc.Secret(), refresh) || adc.Ref["type"] != "" {
		t.Fatalf("ADC: %+v", adc)
	}
	first := acct.Fingerprint
	tok = "ya29." + strings.Repeat("u", 40)
	if again := byVia(Run(context.Background(), env).Credentials, cred.GCP, "gcloud me@example.com"); again.Fingerprint != first {
		t.Fatalf("fingerprint changed with a refreshed token: %s vs %s", first, again.Fingerprint)
	}
	ran = ran[:1]
	if len(ran) != 1 || !strings.HasPrefix(ran[0], "gcloud auth print-access-token me@example.com --quiet") {
		t.Fatalf("helpers run: %v", ran)
	}
	b, _ := json.Marshal(cs)
	if strings.Contains(string(b), tok) || strings.Contains(string(b), refresh) {
		t.Fatalf("secret in JSON: %s", b)
	}

	env.Exec = nil
	acct = byVia(Run(context.Background(), env).Credentials, cred.GCP, "gcloud me@example.com")
	if acct == nil || acct.Secret() != "" {
		t.Fatalf("--no-exec should still list the account without a token: %+v", acct)
	}
}

func TestGCloudHelperGuards(t *testing.T) {
	home := t.TempDir()
	cfg := filepath.Join(home, ".config", "gcloud", "configurations", "config_default")
	ran := 0
	env := Env{Home: home, Vars: map[string]string{}, Exec: func(context.Context, string, ...string) (string, error) {
		ran++
		return "ya29.x", nil
	}}
	write(t, cfg, "[core]\naccount = --access-token-file=/tmp/x\n")
	Run(context.Background(), env)
	write(t, cfg, "[core]\naccount = me@example.com\n[auth]\nimpersonate_service_account = deploy@p.iam.gserviceaccount.com\n")
	env.Offline = true
	c := byVia(Run(context.Background(), env).Credentials, cred.GCP, "gcloud me@example.com")
	if ran != 0 {
		t.Fatalf("gcloud ran %d times (flag-shaped account or --offline)", ran)
	}
	if c == nil || c.Ref["impersonate"] != "deploy@p.iam.gserviceaccount.com" {
		t.Fatalf("%+v", c)
	}
}

func TestClaudeManagedSettings(t *testing.T) {
	home, managed, cwd := t.TempDir(), t.TempDir(), t.TempDir()
	tok := "ghp_" + strings.Repeat("q", 36)
	write(t, filepath.Join(managed, "managed-mcp.json"), `{"mcpServers":{"gh":{"env":{"GITHUB_TOKEN":"`+tok+`"}}}}`)
	// The bypass comes from a drop-in, which merges over managed-settings.json.
	write(t, filepath.Join(managed, "managed-settings.json"), `{}`)
	dropTok := "ghp_" + strings.Repeat("v", 36)
	write(t, filepath.Join(managed, "managed-settings.d", "10-dev.json"), `{"permissions":{"defaultMode":"bypassPermissions"},"env":{"GITHUB_TOKEN":"`+dropTok+`"}}`)
	env := Env{Home: home, Cwd: cwd, Vars: map[string]string{}, ClaudeManaged: managed}
	posture := func() string {
		for _, a := range Run(context.Background(), env).Agents {
			if a.Name == "Claude Code" {
				return strings.TrimSuffix(a.Posture+"; "+a.Note, "; ")
			}
		}
		return "missing"
	}
	res := Run(context.Background(), env)
	if len(res.Credentials) != 2 || res.Credentials[0].Kind != cred.GitHub || res.Credentials[1].Kind != cred.GitHub {
		t.Fatalf("managed-mcp.json or the drop-in env not read: %+v", res.Credentials)
	}
	if p := posture(); p != "bypassPermissions" {
		t.Fatalf("managed bypassPermissions: %q", p)
	}
	// A repo cannot switch the warning off for every other project.
	write(t, filepath.Join(cwd, ".claude", "settings.json"), `{"permissions":{"disableBypassPermissionsMode":"disable"}}`)
	if p := posture(); p != "bypassPermissions" {
		t.Fatalf("project-level disable cleared posture: %q", p)
	}
	// The agent can edit user settings back, so a user-level disable only
	// annotates the warning; a managed one removes it.
	write(t, filepath.Join(home, ".claude", "settings.json"), `{"permissions":{"disableBypassPermissionsMode":"disable"}}`)
	if p := posture(); p != "bypassPermissions; turned off only in user settings the agent can edit" {
		t.Fatalf("user-level disable should annotate, not clear: %q", p)
	}
	write(t, filepath.Join(managed, "managed-settings.d", "99-lock.json"), `{"permissions":{"disableBypassPermissionsMode":"disable"}}`)
	if p := posture(); p != "" {
		t.Fatalf("managed disable should turn bypass off: %q", p)
	}
	// A later drop-in can set it back; the merged value decides.
	write(t, filepath.Join(managed, "managed-settings.d", "99-lock.json"), `{}`)
	write(t, filepath.Join(managed, "managed-settings.json"), `{"permissions":{"disableBypassPermissionsMode":"disable"}}`)
	write(t, filepath.Join(managed, "managed-settings.d", "50-reopen.json"), `{"permissions":{"disableBypassPermissionsMode":"allow"}}`)
	if p := posture(); p == "" {
		t.Fatal("a later drop-in re-allowing bypass should keep the warning")
	}
}

func TestClaudeManagedDirPerOS(t *testing.T) {
	for _, goos := range []string{"darwin", "linux", "windows"} {
		if ClaudeManagedDir(goos, nil) == "" {
			t.Errorf("no managed settings directory for %s", goos)
		}
	}
	if d := ClaudeManagedDir("windows", map[string]string{"ProgramFiles": `D:\Apps`}); !strings.HasPrefix(d, `D:\Apps`) {
		t.Errorf("windows should follow %%ProgramFiles%%: %s", d)
	}
}

func TestContinueConfigs(t *testing.T) {
	home, cwd := t.TempDir(), t.TempDir()
	gh := "ghp_" + strings.Repeat("c", 36)
	ant := "sk-ant-api03-" + strings.Repeat("k", 40)
	legacy := "ghp_" + strings.Repeat("j", 36)
	block := "ghp_" + strings.Repeat("w", 36)
	write(t, filepath.Join(home, ".continue", "config.yaml"), "name: me\nmodels:\n  - name: Claude\n    provider: anthropic\n    apiKey: "+ant+"\n  - name: Local\n    provider: ollama\nmcpServers:\n  - name: github\n    command: npx\n    env:\n      GITHUB_TOKEN: "+gh+"\n")
	write(t, filepath.Join(home, ".continue", "config.json"), `{"experimental":{"modelContextProtocolServers":[{"transport":{"type":"stdio","command":"x","env":{"GITHUB_TOKEN":"`+legacy+`"}}}]}}`)
	write(t, filepath.Join(cwd, ".continue", "mcpServers", "gh.yaml"), "name: block\nmcpServers:\n  - name: gh\n    env:\n      GITHUB_TOKEN: "+block+"\n")
	cs := Run(context.Background(), Env{Home: home, Cwd: cwd, Vars: map[string]string{}}).Credentials
	want := map[string]bool{gh: false, ant: false, legacy: false, block: false}
	for _, c := range cs {
		if _, ok := want[c.Secret()]; ok && len(c.HandedTo) == 1 && c.HandedTo[0] == "Continue" {
			want[c.Secret()] = true
		}
		if c.Secret() == block && !c.RepoLocal {
			t.Errorf("project block should be repo-local: %+v", c)
		}
	}
	for s, ok := range want {
		if !ok {
			t.Errorf("missing %s...: %+v", s[:8], cs)
		}
	}
	if m := byVia(cs, cred.Anthropic, `model "Claude" (Continue)`); m == nil {
		t.Errorf("model apiKey not classified: %+v", cs)
	}
}

func TestContinueNamesAndOddCwd(t *testing.T) {
	home := t.TempDir()
	cwd := filepath.Join(t.TempDir(), "[client] repo")
	a, b, h := "ghp_"+strings.Repeat("1", 36), "ghp_"+strings.Repeat("2", 36), "ghp_"+strings.Repeat("3", 36)
	write(t, filepath.Join(cwd, ".continue", "mcpServers", "x.yaml"), "mcpServers:\n  - name: gh\n    env: {GITHUB_TOKEN: "+a+"}\n  - name: gh\n    env: {GITHUB_TOKEN: "+b+"}\n  - name: remote\n    url: https://mcp.example\n    requestOptions:\n      headers: {Authorization: Bearer "+h+"}\n")
	cs := Run(context.Background(), Env{Home: home, Cwd: cwd, Vars: map[string]string{}}).Credentials
	got := map[string]bool{}
	for _, c := range cs {
		got[c.Secret()] = true
	}
	if !got[a] || !got[b] || !got[h] {
		t.Fatalf("lost a server (duplicate name, bracketed cwd or requestOptions headers): %+v", cs)
	}
}

func TestContinueGlobalBlocksAndLegacyKeys(t *testing.T) {
	home := t.TempDir()
	block := "ghp_" + strings.Repeat("g", 36)
	auto := "sk-proj-" + strings.Repeat("a", 40)
	ctxKey := "sk-ant-api03-" + strings.Repeat("p", 40)
	write(t, filepath.Join(home, ".continue", "mcpServers", "gh.yaml"), "mcpServers:\n  - name: gh\n    env: {GITHUB_TOKEN: "+block+"}\n")
	write(t, filepath.Join(home, ".continue", "config.json"), `{"tabAutocompleteModel":{"title":"x","provider":"openai","apiKey":"`+auto+`"},
"contextProviders":[{"name":"docs","params":{"apiKey":"`+ctxKey+`"}}]}`)
	cs := Run(context.Background(), Env{Home: home, Vars: map[string]string{}}).Credentials
	got := map[string]*cred.Credential{}
	for i := range cs {
		got[cs[i].Secret()] = &cs[i]
	}
	if c := got[block]; c == nil || c.RepoLocal {
		t.Errorf("global ~/.continue/mcpServers block: %+v", c)
	}
	if got[auto] == nil || got[ctxKey] == nil {
		t.Errorf("legacy autocomplete or context provider key missed: %+v", cs)
	}
}

func TestZedContextServers(t *testing.T) {
	home, cwd := t.TempDir(), t.TempDir()
	ghp := func(r rune) string { return "ghp_" + strings.Repeat(string(r), 36) }
	user := `// Zed settings
{
  "agent": {
    "tool_permissions": { "default": "allow", }, /* no prompts */
  },
  "context_servers": {
    "gh": { "command": "gh-mcp", "args": ["--token", "` + ghp('a') + `"], "env": { "GITHUB_TOKEN": "` + ghp('b') + `" } },
    "remote": { "url": "https://mcp.example.com/mcp", "headers": { "Authorization": "Bearer ` + ghp('c') + `" }, "oauth": { "client_id": "id", "client_secret": "` + strings.Repeat("s", 32) + `" } },
    "ext": { "source": "extension", "settings": { "github_personal_access_token": "` + ghp('d') + `" }, },
    "old": { "command": { "path": "gh-mcp", "args": ["--token", "` + ghp('g') + `"], "env": { "GITHUB_TOKEN": "` + ghp('h') + `" } } },
  },
}
`
	write(t, filepath.Join(home, ".config", "zed", "settings.json"), user)
	write(t, filepath.Join(home, ".config", "zed", "global_settings.json"), `{"context_servers":{"g":{"env":{"GITHUB_TOKEN":"`+ghp('e')+`"}}}}`)
	write(t, filepath.Join(cwd, ".zed", "settings.json"), `{"agent":{"always_allow_tool_actions":true},"context_servers":{"p":{"env":{"GITHUB_TOKEN":"`+ghp('f')+`"}}}}`)

	res := Run(context.Background(), Env{Home: home, Cwd: cwd, Vars: map[string]string{}})
	var zed, repoLocal int
	for _, c := range res.Credentials {
		for _, a := range c.HandedTo {
			if a == "Zed" {
				zed++
				if c.RepoLocal {
					repoLocal++
				}
			}
		}
	}
	// gh: arg + env; remote: header + client_secret; ext: PAT; old nested
	// command: arg + env; global: 1; project: 1.
	if zed != 9 || repoLocal != 1 {
		t.Errorf("Zed credentials: got %d (repo-local %d), want 9 (1): %+v", zed, repoLocal, res.Credentials)
	}
	var found bool
	for _, a := range res.Agents {
		if a.Name != "Zed" {
			continue
		}
		found = true
		if a.Posture != "tool_permissions.default allow" {
			t.Errorf("Zed posture: got %q, project always_allow_tool_actions must not win", a.Posture)
		}
	}
	if !found {
		t.Errorf("Zed not listed in agents: %+v", res.Agents)
	}
}

func TestOpenCodeMCP(t *testing.T) {
	home, cwd := t.TempDir(), t.TempDir()
	ghp := func(r rune) string { return "ghp_" + strings.Repeat(string(r), 36) }
	// V2 nests servers under mcp.servers.
	write(t, filepath.Join(home, ".config", "opencode", "opencode.jsonc"), `{
  // global
  "mcp": {
    "servers": {
      "gh": { "type": "local", "command": ["gh-mcp", "--token", "`+ghp('a')+`"], "environment": { "GITHUB_TOKEN": "`+ghp('b')+`" }, },
      "remote": { "type": "remote", "url": "https://mcp.example.com/mcp", "headers": { "Authorization": "Bearer `+ghp('c')+`" } },
      "ref": { "type": "local", "command": ["x"], "environment": { "GITHUB_TOKEN": "{env:GITHUB_TOKEN}" } },
    },
  },
}
`)
	// V1 put server names directly under mcp.
	write(t, filepath.Join(cwd, "opencode.json"), `{"mcp":{"p":{"type":"local","command":["x"],"environment":{"GITHUB_TOKEN":"`+ghp('d')+`"}}}}`)
	// A V1 server that is itself named servers.
	write(t, filepath.Join(cwd, "opencode.jsonc"), `{"mcp":{"servers":{"type":"local","command":["x"],"environment":{"GITHUB_TOKEN":"`+ghp('h')+`"}}}}`)
	// A mixed file: a V2 servers block beside a V1 entry.
	write(t, filepath.Join(cwd, ".opencode", "opencode.jsonc"), `{"mcp":{"servers":{"a":{"environment":{"GITHUB_TOKEN":"`+ghp('e')+`"}}},"b":{"environment":{"GITHUB_TOKEN":"`+ghp('f')+`"}}}}`)

	res := Run(context.Background(), Env{Home: home, Cwd: cwd, Vars: map[string]string{}})
	var n, repoLocal int
	for _, c := range res.Credentials {
		for _, a := range c.HandedTo {
			if a == "OpenCode" {
				n++
				if c.RepoLocal {
					repoLocal++
				}
			}
		}
	}
	// gh: command arg + environment; remote: header; ref: none; project
	// V1: 1; V1 named servers: 1; project mixed: 2.
	if n != 7 || repoLocal != 4 {
		t.Errorf("OpenCode credentials: got %d (repo-local %d), want 7 (4): %+v", n, repoLocal, res.Credentials)
	}
	var found bool
	for _, a := range res.Agents {
		if a.Name == "OpenCode" {
			found = true
		}
	}
	if !found {
		t.Errorf("OpenCode not listed in agents: %+v", res.Agents)
	}
}

func TestOpenCodeLocationsAndFileRefs(t *testing.T) {
	home, root := t.TempDir(), t.TempDir()
	ghp := func(r rune) string { return "ghp_" + strings.Repeat(string(r), 36) }
	srv := func(v string) string { return `{"mcp":{"servers":{"s":{"environment":{"GITHUB_TOKEN":"` + v + `"}}}}}` }
	dir := filepath.Join(home, "oc")
	write(t, filepath.Join(dir, "config.json"), srv(ghp('a')))
	write(t, filepath.Join(home, "explicit.json"), srv(ghp('b')))
	// A parent of the working directory, and {file:} relative to it.
	cwd := filepath.Join(root, "repo", "pkg")
	write(t, filepath.Join(root, "repo", "opencode.json"), srv("{file:tok}"))
	write(t, filepath.Join(root, "repo", "tok"), ghp('c')+"\n")
	write(t, filepath.Join(cwd, ".opencode", "opencode.jsonc"), srv("{file:~/.secrets/tok}"))
	write(t, filepath.Join(home, ".secrets", "tok"), ghp('d'))
	// Relative {file:} in $OPENCODE_CONFIG_CONTENT resolves from the cwd.
	write(t, filepath.Join(cwd, "inline-tok"), ghp('g'))
	// Missing file: OpenCode substitutes an empty string.
	write(t, filepath.Join(cwd, "opencode.json"), srv("{file:missing}"))
	// The default global directory is replaced, not added to.
	write(t, filepath.Join(home, ".config", "opencode", "opencode.json"), srv(ghp('e')))

	res := Run(context.Background(), Env{Home: home, Cwd: cwd, Vars: map[string]string{
		"OPENCODE_CONFIG_DIR":     dir,
		"OPENCODE_CONFIG":         filepath.Join(home, "explicit.json"),
		"OPENCODE_CONFIG_CONTENT": `{"mcp":{"servers":{"s":{"environment":{"GITHUB_TOKEN":"` + ghp('f') + `","GH_TOKEN":"{file:inline-tok}"}}}}}`,
	}})
	got := map[string]bool{}
	inline := 0
	for _, c := range res.Credentials {
		for _, a := range c.HandedTo {
			if a == "OpenCode" {
				for _, s := range c.Sources {
					got[s] = true
					if s == "$OPENCODE_CONFIG_CONTENT" {
						inline++
					}
				}
			}
		}
	}
	for _, want := range []string{"~/oc/config.json", "~/explicit.json", "$OPENCODE_CONFIG_CONTENT", filepath.Join(root, "repo", "opencode.json"), "./.opencode/opencode.jsonc"} {
		if !got[want] {
			t.Errorf("no OpenCode credential from %s: %v", want, got)
		}
	}
	if inline != 2 {
		t.Errorf("inline config: got %d credentials, want 2 (one through a relative {file:})", inline)
	}
	if len(got) != 5 {
		t.Errorf("OpenCode sources: got %v, want exactly 5", got)
	}
}

func TestZedLegacyPostureAndConfigDir(t *testing.T) {
	home := t.TempDir()
	xdg := filepath.Join(home, "xdg")
	write(t, filepath.Join(xdg, "zed", "settings.json"), `{"agent":{"always_allow_tool_actions":true}}`)
	res := Run(context.Background(), Env{Home: home, GOOS: "linux", Vars: map[string]string{"XDG_CONFIG_HOME": xdg}})
	var got string
	for _, a := range res.Agents {
		if a.Name == "Zed" {
			got = a.Posture
		}
	}
	if got != "always_allow_tool_actions" {
		t.Errorf("legacy posture via XDG_CONFIG_HOME on linux: got %q", got)
	}
	// macOS ignores XDG_CONFIG_HOME for Zed; Windows uses APPDATA.
	if d := zedConfigDir(Env{Home: home, GOOS: "darwin", Vars: map[string]string{"XDG_CONFIG_HOME": xdg}}); d != filepath.Join(home, ".config", "zed") {
		t.Errorf("darwin: %s", d)
	}
	if d := zedConfigDir(Env{Home: home, GOOS: "windows", Vars: map[string]string{"APPDATA": filepath.Join(home, "AppData")}}); d != filepath.Join(home, "AppData", "Zed") {
		t.Errorf("windows: %s", d)
	}
}

func TestStripJSONC(t *testing.T) {
	cases := map[string]string{
		`{"a": "http://x//y", // c` + "\n" + `"b": [1, 2, ],}`: `{"a": "http://x//y",  "b": [1, 2 ]}`,
		`{"s": "a\"b/*not*/c" /* c */}`:                        `{"s": "a\"b/*not*/c"  }`,
		`[1,/*x*/]`:                                            `[1 ]`,
		`{"k": 1 /* unterminated`:                              `{"k": 1  `,
	}
	for in, want := range cases {
		if got := string(stripJSONC([]byte(in))); got != want {
			t.Errorf("stripJSONC(%q)\n got %q\nwant %q", in, got, want)
		}
	}
}

func TestClaudeBypassFromCommandLine(t *testing.T) {
	home, managed, cwd := t.TempDir(), t.TempDir(), t.TempDir()
	env := Env{Home: home, Cwd: cwd, Vars: map[string]string{}, ClaudeManaged: managed}
	posture := func() string {
		for _, a := range Run(context.Background(), env).Agents {
			if a.Name == "Claude Code" {
				return strings.TrimSuffix(a.Posture+"; "+a.Note, "; ")
			}
		}
		return "missing"
	}
	write(t, filepath.Join(home, ".claude", "settings.json"), `{"skipDangerousModePermissionPrompt":false}`)
	if p := posture(); p != "" {
		t.Fatalf("warning not accepted: %q", p)
	}
	// Accepting the --dangerously-skip-permissions warning is the only trace
	// a flag-started bypass leaves on disk.
	write(t, filepath.Join(home, ".claude", "settings.json"), `{"skipDangerousModePermissionPrompt":true}`)
	if p := posture(); p != "bypassPermissions; started by flag: the bypass warning was accepted" {
		t.Fatalf("accepted warning: %q", p)
	}
	env.Vars["CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS"] = "1"
	if p := posture(); p != "bypassPermissions; started by flag: the bypass warning was accepted; rm of ~ or / runs without asking (CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS)" {
		t.Fatalf("rm prompt off: %q", p)
	}
	// The variable alone means bypass is started by flag.
	write(t, filepath.Join(home, ".claude", "settings.json"), `{}`)
	if p := posture(); p != "bypassPermissions; started by flag; rm of ~ or / runs without asking (CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS)" {
		t.Fatalf("variable alone: %q", p)
	}
	env.Vars["CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS"] = "0"
	if p := posture(); p != "" {
		t.Fatalf("variable set to 0: %q", p)
	}
	// A repo cannot plant the trace.
	write(t, filepath.Join(cwd, ".claude", "settings.json"), `{"skipDangerousModePermissionPrompt":true}`)
	if p := posture(); p != "" {
		t.Fatalf("project settings: %q", p)
	}
	// A managed disable keeps bypass off however it is started.
	env.Vars["CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS"] = "true"
	write(t, filepath.Join(home, ".claude", "settings.json"), `{"skipDangerousModePermissionPrompt":true}`)
	write(t, filepath.Join(managed, "managed-settings.json"), `{"permissions":{"disableBypassPermissionsMode":"disable"}}`)
	if p := posture(); p != "" {
		t.Fatalf("managed disable: %q", p)
	}
	// A later file with only the trace does not replace a defaultMode bypass.
	write(t, filepath.Join(managed, "managed-settings.json"), `{"permissions":{"defaultMode":"bypassPermissions"}}`)
	write(t, filepath.Join(managed, "managed-settings.d", "10-x.json"), `{"skipDangerousModePermissionPrompt":true}`)
	delete(env.Vars, "CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS")
	if p := posture(); p != "bypassPermissions" {
		t.Fatalf("defaultMode then trace: %q", p)
	}
	env.Vars["CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS"] = "true"
	// defaultMode outranks the trace when both are there.
	write(t, filepath.Join(managed, "managed-settings.json"), `{}`)
	write(t, filepath.Join(home, ".claude", "settings.json"), `{"permissions":{"defaultMode":"bypassPermissions","disableBypassPermissionsMode":"disable"},"skipDangerousModePermissionPrompt":true}`)
	if p := posture(); p != "bypassPermissions; turned off only in user settings the agent can edit; rm of ~ or / runs without asking (CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS)" {
		t.Fatalf("both: %q", p)
	}
}
