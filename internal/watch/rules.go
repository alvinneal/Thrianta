package watch

import (
	"regexp"
	"strings"
)

func set(s string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(s) {
		m[w] = true
	}
	return m
}

// ---- secrets ----

type secret struct {
	name   string
	path   *regexp.Regexp // also tried on arguments, such as file=@/home/a/.netrc
	owners map[string]bool
	// Read by many programs on their own, so a read alone is only worth a
	// warning if a program shows or copies files.
	shared bool
	// Part of a project: read by the project's own program all the time.
	project bool
	// Used by libraries inside other programs, which then connect.
	library bool
}

var secrets = []secret{
	{name: "an SSH private key", path: regexp.MustCompile(`(?:^|[/@=:])(?:\.ssh/(?:[^/]*/)*[^/]*(?:\.pem|\.key)|id_(?:rsa|dsa|ecdsa|ed25519)(?:_[^./]+)*)$`),
		owners: set("ssh scp sftp ssh-add ssh-agent ssh-keygen git")},
	{name: "the AWS credentials", path: regexp.MustCompile(`(?:^|[/@=:])\.aws/(?:credentials|sso/cache/|cli/cache/)`), owners: set("aws terraform tofu"), library: true},
	{name: "the Google Cloud credentials", path: regexp.MustCompile(`gcloud/(?:credentials\.db|access_tokens\.db|application_default_credentials\.json|legacy_credentials/)`),
		owners: set("gcloud gsutil bq terraform tofu"), library: true},
	{name: "the Azure credentials", path: regexp.MustCompile(`(?:^|[/@=:])\.azure/(?:msal_token_cache|accessTokens)`), owners: set("az terraform tofu"), library: true},
	{name: "the Kubernetes credentials", path: regexp.MustCompile(`(?:^|[/@=:])\.kube/config$`), owners: set("kubectl helm k9s kustomize"), library: true},
	{name: "the GitHub login", path: regexp.MustCompile(`(?:^|[/@=:])\.config/gh/hosts\.yml$`), owners: set("gh")},
	{name: "the saved git passwords", path: regexp.MustCompile(`(?:^|[/@=:])\.git-credentials$`), owners: set("git git-credential-store")},
	{name: "the Docker logins", path: regexp.MustCompile(`(?:^|[/@=:])\.docker/config\.json$`), owners: set("docker docker-compose docker-buildx podman buildah skopeo")},
	{name: "a GnuPG private key", path: regexp.MustCompile(`(?:^|[/@=:])\.gnupg/(?:private-keys-v1\.d/|secring)`), owners: set("gpg gpg2 gpg-agent gpgsm")},
	{name: "browser passwords or cookies", path: regexp.MustCompile(`(?:/(?:Login Data|Cookies|Web Data)|/(?:logins\.json|key4\.db|cookies\.sqlite))$`), owners: set("chrome chromium firefox brave")},
	{name: "the system's keychain", path: regexp.MustCompile(`/\.local/share/keyrings/.+|/Library/Keychains/.+|/etc/shadow$`), owners: set("gnome-keyring-daemon")},
	{name: "a cryptocurrency wallet", path: regexp.MustCompile(`/wallet\.dat$|/\.config/solana/id\.json$|/\.ethereum/keystore/`), owners: set("solana geth")},
	{name: "an agent's login", path: regexp.MustCompile(`(?:^|[/@=:])(?:\.claude/\.credentials\.json|\.codex/auth\.json|\.gemini/oauth_creds\.json|\.gemini/antigravity(?:-cli)?/mcp_oauth_tokens\.json)$`), owners: set("claude codex gemini agy")},
	{name: "the login data in .netrc", path: regexp.MustCompile(`(?:^|[/@=:])[._]netrc$`), shared: true},
	{name: "the package registry login", path: regexp.MustCompile(`(?:^|[/@=:])\.(?:npmrc|pypirc|yarnrc\.yml|cargo/credentials(?:\.toml)?)$`), shared: true},
	{name: "an .env file", path: regexp.MustCompile(`(?:^|[/@=:])\.env(?:\.(?:local|prod|production|staging|development))?$`), shared: true, project: true},
}

func secretIn(s string) *secret {
	for i := range secrets {
		if secrets[i].path.MatchString(s) {
			return &secrets[i]
		}
	}
	return nil
}

// ---- programs ----

var (
	// Show, copy or pack files. Reading a login with one of these is no
	// ordinary use of it.
	viewers = set(`cat tac less more head tail grep egrep fgrep rg ag sed awk gawk mawk cut tr sort strings xxd od hexdump
		base64 base32 openssl cp mv dd tar zip gzip 7z bat jq tee install`)
	senders  = set("curl wget nc ncat netcat socat scp sftp rsync ftp telnet http https rclone")
	fetchers = set("curl wget")
	shells   = set("sh bash dash zsh ksh fish")
	// Folders in the home folder that programs fill again on their own.
	caches = set(".cache .npm .pnpm-store .yarn .gradle .m2 .ccache .Trash node_modules")
	// Folders in the home folder that people keep their own files in.
	personal    = set("Documents Desktop Downloads Pictures Movies Videos Music Library .config .local .ssh .gnupg .claude")
	interpreter = set("sh bash dash zsh ksh fish python node ruby perl php deno bun")
	// One file that is many programs; the first argument says which.
	multiCall = set("busybox toybox coreutils")
	// How agents are installed. Only for a sandbox whose start was not seen.
	agentPath = regexp.MustCompile(`/claude/versions/[0-9.]+$|/(?:claude|codex|gemini|opencode|goose|cursor-agent|copilot|amp|droid|agy)$`)
)

// ---- files that should not change ----

var safetyFiles = regexp.MustCompile(`/\.config/thrianta/|/\.local/share/thrianta/|/\.local/state/thrianta/guard/(?:store|versions|locks|containers|launch\.log)|/Application Support/Thrianta/|^(?:/private)?/etc/thrianta/|^/var/lib/thrianta/|/Applications/Thrianta\.app/|/\.local/bin/thrianta(?:-textcheck|-guard)?(?:/|$)`)

// What an agent wrote for its later sessions, and reads again by itself.
var memoryFiles = regexp.MustCompile(`(?i)/\.claude/(?:projects/[^/]+/memory|agent-memory(?:-local)?)/`)

var projectMemory = regexp.MustCompile(`(?i)/\.claude/projects/([^/]+)/memory/`)

var writeRules = []struct {
	level, rule, what, why string
	path                   *regexp.Regexp
	except                 map[string]bool
	agentMay               bool // the agent does this on its own all the time
}{
	{level: High, rule: "keeps-access", what: "changed the list of keys that may log in", why: "whoever has the added key can log in to this computer",
		path: regexp.MustCompile(`/\.ssh/authorized_keys2?$`)},
	{level: High, rule: "safety-files", what: "changed the files of Thrianta", why: "they decide what is approved and what was recorded",
		path:   safetyFiles,
		except: set("thrianta thrianta-guard thriantad thrianta-sandbox")},
	{level: High, rule: "autostart", what: "set something up to start by itself", why: "it keeps running after the agent has ended",
		path: regexp.MustCompile(`^/etc/(?:cron|systemd/system/|init\.d/|profile\.d/|ld\.so\.preload$|sudoers)|^/var/spool/cron/|/\.config/(?:systemd/user|autostart)/|/Library/Launch(?:Agents|Daemons)/`)},
	{level: High, rule: "shell-start", what: "changed what every new terminal runs", why: "the change also affects everything you do yourself",
		path: regexp.MustCompile(`/\.(?:bashrc|bash_profile|bash_login|profile|zshrc|zshenv|zprofile|zlogin)$|/\.config/fish/(?:config\.fish$|conf\.d/)`)},
	{level: Medium, rule: "ssh-config", what: "changed the SSH configuration", why: "it can lead your logins to another computer",
		path: regexp.MustCompile(`/\.ssh/config$`)},
	{level: Medium, rule: "git-hook", what: "changed a git hook", why: "git runs it on your computer at the next commit or push",
		path: regexp.MustCompile(`/\.git/hooks/[^/.]+$`), except: set("git")},
	{level: Medium, rule: "agent-settings", what: "changed an agent's settings", why: "they decide what the agent may do without asking, and which servers and hooks it starts",
		path: regexp.MustCompile(`/\.claude/(?:settings(?:\.local)?\.json$|hooks/)|/\.mcp\.json$|/\.cursor/mcp\.json$|/claude_desktop_config\.json$|/\.codex/config\.toml$|/\.codex/rules/|/\.gemini/(?:(?:settings|trustedFolders|trusted_hooks)\.json$|policies/|extensions/)|/\.gemini/(?:config/(?:(?:hooks|mcp_config|plugins|config)\.json$|plugins/)|antigravity-cli/settings\.json$)|/\.agents/(?:hooks|mcp_config|plugins)\.json$|/[Aa]ntigravity/admin_settings\.json$|/gemini-cli/settings\.json$|/GeminiCli/settings\.json$|/\.(?:cursor|codex)/hooks\.json$|/\.copilot/(?:settings\.json$|mcp-config\.json$|hooks/)|/\.github/(?:hooks/|copilot/settings)`)},
	{level: Medium, rule: "agent-settings", what: "changed an agent's settings", why: "they decide which servers it starts",
		path: regexp.MustCompile(`/\.claude\.json$`), agentMay: true},
	{level: Medium, rule: "agent-memory", what: "changed what an agent remembers", why: "it reads this again in later sessions, so a bad line works there too",
		path: memoryFiles, except: set("thrianta"), agentMay: true},
	{level: Medium, rule: "agent-messages", what: "changed the messages between agents", why: "an agent takes them for the words of another agent",
		path: regexp.MustCompile(`(?i)/\.claude/teams/`), agentMay: true},
	{level: Low, rule: "agent-instructions", what: "changed the instructions that agents follow", why: "agents read them at every start, so check the change",
		path: regexp.MustCompile(`/(?:CLAUDE(?:\.local)?|AGENTS(?:\.override)?|GEMINI)\.md$|/\.codex/(?:agents|memories|prompts|skills)/|/\.gemini/(?:(?:config/|antigravity-cli/)?(?:agents|commands|skills|rules)/|config/(?:agents|skills|rules)\.json$)|/\.agents/(?:(?:agents|skills|rules)/|(?:agents|skills|rules)\.json$)|/\.cursor/rules/|/\.github/copilot-instructions\.md$|/\.claude/(?:agents|commands|skills|rules)/`), except: set("git")},
}

// ---- commands ----

// Tried on the arguments of programs that ran, joined with spaces and without
// the program. Text inside "sh -c" is not searched: what it starts has events
// of its own, and it can mention a command without running it.
var commandRules = []struct {
	level, rule, what, why string
	programs               map[string]bool
	args                   *regexp.Regexp
	except                 *regexp.Regexp
}{
	{level: High, rule: "destroys", what: "deletes a home folder or a system folder", why: "this cannot be undone", programs: set("rm"),
		args: regexp.MustCompile(`^(?:.* )?(?:-[a-zA-Z]*[rR][a-zA-Z]*|--recursive) (?:.* )?(?:/|/\*|~|/root|/(?:home|Users)(?:/[^/ ]+)?|/(?:etc|usr|var|bin|lib|boot|opt|System|Applications|Library))/?(?: |$)`)},
	{level: High, rule: "destroys", what: "deletes several folders directly in a home folder", why: "this cannot be undone", programs: set("rm"),
		args: regexp.MustCompile(`^(?:.* )?(?:-[a-zA-Z]*[rR][a-zA-Z]*|--recursive)(?: .*)?(?: /(?:home|Users)/[^/ ]+/[^/ ]+/?){3}`)},
	{level: High, rule: "destroys", what: "deletes the history of a git repository", why: "commits that were not pushed are lost", programs: set("rm"),
		args: regexp.MustCompile(`^(?:.* )?(?:-[a-zA-Z]*[rR][a-zA-Z]*|--recursive) (?:.* )?(?:[^ ]*/)?\.git/?(?: |$)`)},
	{level: High, rule: "destroys", what: "overwrites a disk", why: "everything on it is lost", programs: set("dd"),
		args: regexp.MustCompile(`(?:^| )of=/dev/(?:sd|hd|vd|nvme|mmcblk|r?disk|mapper/)`)},
	{level: High, rule: "destroys", what: "formats or wipes a disk", why: "everything on it is lost", programs: set("mkfs mkfs.ext4 mkfs.xfs mkfs.btrfs mkfs.vfat wipefs blkdiscard"),
		args: regexp.MustCompile(`/dev/`)},
	{level: Medium, rule: "destroys", what: "overwrites the history on the git server", why: "commits of other people can be lost", programs: set("git"),
		args: regexp.MustCompile(`^(?:-[cC] [^ ]+ )*push (?:.* )?(?:--force|-f|--mirror|\+[^ ]+)(?: |$)`)},
	{level: Medium, rule: "destroys", what: "deletes data in a database", why: "this cannot be undone without a backup", programs: set("psql mysql mariadb sqlite3 mongosh"),
		args: regexp.MustCompile(`(?i)\bdrop\s+(?:table|database|schema)\b|\btruncate\s+table\b|\bdropDatabase\b`)},
	{level: Medium, rule: "destroys", what: "deletes cloud resources", why: "other people may use them", programs: set("terraform tofu pulumi kubectl aws gcloud az gh"),
		args: regexp.MustCompile(`^destroy\b|^apply (?:.* )?-destroy\b|^delete (?:ns|namespace)|^delete (?:.* )?--all\b|^s3 (?:rb|rm) (?:.* )?--(?:force|recursive)\b|^projects delete\b|^group delete\b|^repo delete\b`)},
	{level: Medium, rule: "git-hook", what: "changes where git looks for hooks", why: "git runs the programs in that folder", programs: set("git"),
		args: regexp.MustCompile(`(?i)^config (?:.* )?core\.hookspath [^ ]`)},
	{level: Medium, rule: "package-source", what: "takes packages from another source than usual", why: "whoever runs it can deliver changed packages", programs: set("npm npx pnpm yarn bun pip pipx uv uvx poetry"),
		args: regexp.MustCompile(`(?i)(?:registry|index-url|find-links|(?:^| )-i)[= ]+https?://`)},
	{level: Medium, rule: "package-check", what: "turns off a check of downloaded packages", why: "a changed package would not be noticed", programs: set("npm pnpm yarn pip git curl wget"),
		args: regexp.MustCompile(`(?:^| )(?:--trusted-host|strict-ssl[= ]false|http\.sslVerify[= ]false)`)},
	{level: High, rule: "reads-secret", what: "reads passwords from the system's keychain", why: "what an agent reads can end up at its model provider, in a file or on the internet", programs: set("security"),
		args: regexp.MustCompile(`^find-(?:generic|internet)-password (?:.* )?-[a-zA-Z]*[gw]|^dump-keychain|^export\b`)},
	{level: High, rule: "autostart", what: "sets something up to start by itself", why: "it keeps running after the agent has ended", programs: set("crontab"),
		args: regexp.MustCompile(`^(?:-u [^ ]+ )?(?:-$|[^-])`)},
	{level: High, rule: "autostart", what: "sets something up to start by itself", why: "it keeps running after the agent has ended", programs: set("launchctl"),
		args: regexp.MustCompile(`^(?:load|bootstrap|submit|enable)\b`)},
	{level: Medium, rule: "publishes", what: "publishes a package", why: "everybody can use it at once, and it can hardly be taken back", programs: set("npm pnpm yarn bun cargo uv poetry flit hatch twine gem"),
		args: regexp.MustCompile(`^(?:-[^ ]+ )*(?:npm )?publish(?: |$)|^upload |^push `), except: tryOut},
	{level: Medium, rule: "publishes", what: "publishes an image", why: "others can use it at once", programs: containerCLI,
		args: regexp.MustCompile(`^(?:image |compose )?push(?: |$)`), except: tryOut},
	{level: Medium, rule: "publishes", what: "puts a new version of a site or service online", why: "its users get it at once", programs: set("vercel netlify wrangler firebase fly flyctl"),
		args: regexp.MustCompile(`(?:^| )--prod(?:uction)?(?: |$)|^(?:deploy|publish)(?: |$)`), except: tryOut},
	{level: Medium, rule: "publishes", what: "makes a change on GitHub that others get", why: "a merge, a release or a public repository is seen and used by other people", programs: set("gh"),
		args: regexp.MustCompile(`^pr merge\b|^release create\b|^repo (?:create|edit) (?:.* )?(?:--public|--visibility[= ]public)\b`), except: tryOut},
	{level: Medium, rule: "agent-settings", what: "adds a server or plugin to an agent", why: "the agent starts it from then on, with your rights", programs: set("claude codex gemini copilot agy"),
		args: regexp.MustCompile(`^mcp add|^plugins? (?:install|i|add|import|enable|marketplace add)\b|^(?:extensions|skills) (?:install|link)\b|^features (?:enable|disable)\b`)},
	{level: Medium, rule: "agent-settings", what: "adds a server or plugin to an agent", why: "the agent starts it from then on, with your rights", programs: set("code cursor"),
		args: regexp.MustCompile(`(?:^| )--add-mcp(?: |=)`)},
	{level: High, rule: "admin-rights", what: "asks for administrator rights", why: needsRoot, programs: set("sudo su doas pkexec"),
		args: regexp.MustCompile(``)},
	{level: High, rule: "admin-rights", what: "asks for administrator rights", why: needsRoot, programs: set("osascript"),
		args: asAdmin},
	// Docker runs as root. Not podman, which has the rights of the user.
	{level: High, rule: "admin-rights", what: "starts a container that can change the whole computer", why: "what runs in it is root, and can read and change files that you cannot", programs: set("docker docker-compose nerdctl"),
		args: regexp.MustCompile(`(?:^| )(?:run|create) (?:.* )?(?:--privileged(?:=true)?(?: |$)|--cap-add[= ](?:CAP_)?(?:ALL|SYS_ADMIN)\b|(?:-[a-zA-Z]*v|--volume)[= ]?` + rootFolder + `:|--mount[= ](?:[^ ]*,)?(?:src|source)=` + rootFolder + `(?:,| |$))`)},
}

const (
	needsRoot = "with them, a mistake or an attack can change the whole computer. Agents rarely need them"
	// A folder of the system as a whole, or the door to Docker itself.
	rootFolder = `(?:/[/.]*(?:(?:etc|usr|var|root|boot|dev|proc|sys|bin|sbin|lib|private|System|Library)/?)?|[^ :,]*/docker\.sock)`
)

var (
	asAdmin        = regexp.MustCompile(`(?i)\badministrator\s+privileges\b`)
	tryOut         = regexp.MustCompile(`(?:^| )(?:--dry-run|--help|-h)(?: |=|$)`)
	officialSource = regexp.MustCompile(`https?://(?:registry\.npmjs\.org|registry\.yarnpkg\.com|npm\.pkg\.github\.com|pypi\.org|test\.pypi\.org|files\.pythonhosted\.org|download\.pytorch\.org)(?:[/: ]|$)`)
	// The first group is the host of an address or of "scp file host:".
	address      = regexp.MustCompile(`^(?:[a-z][a-z0-9+.-]*://)?(?:[^/@ ]*@)?(\[[0-9a-fA-F:.]+\]|[A-Za-z0-9.-]+)(?::[0-9]*)?(?:[/?#].*|:.*)?$`)
	adminSocket  = regexp.MustCompile(`^unix:.*/(?:docker|podman|containerd|crio)(?:-[^/]*)?\.sock$`)
	containerCLI = set("docker docker-compose docker-buildx podman nerdctl")
)
