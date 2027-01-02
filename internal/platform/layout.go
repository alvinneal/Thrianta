package platform

import "github.com/alvinneal/Thrianta/internal/fsview"

// KnownBinDirs are directories searched for executables in addition to PATH,
// because agent installers often put binaries in places a non-login shell's
// PATH may miss.
func KnownBinDirs(r PathResolver) []string {
	h := r.Home()
	var dirs []string
	switch r.OS() {
	case Linux:
		dirs = []string{h + "/.local/bin", h + "/bin", h + "/.cargo/bin", h + "/go/bin", h + "/.npm-global/bin", h + "/.bun/bin", h + "/.deno/bin",
			"/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/snap/bin", "/home/linuxbrew/.linuxbrew/bin", "/var/lib/flatpak/exports/bin", h + "/.local/share/flatpak/exports/bin"}
	case Darwin:
		dirs = []string{h + "/.local/bin", h + "/bin", h + "/.cargo/bin", h + "/go/bin", h + "/.npm-global/bin", h + "/.bun/bin", h + "/.deno/bin", h + "/Library/pnpm", h + "/.docker/bin", h + "/.opencode/bin",
			"/opt/homebrew/bin", "/opt/local/bin", "/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin"}
	case Windows:
		la := r.DataDir()
		dirs = []string{h + "/.local/bin", h + "/.cargo/bin", h + "/go/bin", r.ConfigDir() + "/npm", la + "/Microsoft/WindowsApps",
			la + "/Programs/Python/Launcher", "C:/Windows/System32", "C:/Program Files/Git/cmd", "C:/Program Files/nodejs", "C:/Program Files/Docker/Docker/resources/bin"}
	}
	out := make([]string, 0, len(dirs))
	for _, d := range dirs {
		if fsview.IsAbs(d) {
			out = append(out, fsview.Clean(d))
		}
	}
	return out
}

// MacAppDirs are the folders macOS applications are installed in: for all
// users, and for this user only.
func MacAppDirs(r PathResolver) []string {
	return []string{"/Applications", r.Home() + "/Applications"}
}

// ExtensionDir is a directory containing editor extensions.
type ExtensionDir struct {
	Product string `json:"product"` // registry id of the host editor
	Path    string `json:"path"`
	Builtin bool   `json:"builtin"`
}

// ExtensionLocator finds editor extension directories.
type ExtensionLocator interface {
	Dirs(r PathResolver) []ExtensionDir
}

type extLocator struct{}

// DefaultExtensionLocator returns the layout-driven locator for any OS.
func DefaultExtensionLocator() ExtensionLocator { return extLocator{} }

func (extLocator) Dirs(r PathResolver) []ExtensionDir {
	h := r.Home()
	d := []ExtensionDir{
		{"vscode", h + "/.vscode/extensions", false},
		{"vscode-insiders", h + "/.vscode-insiders/extensions", false},
		{"vscodium", h + "/.vscode-oss/extensions", false},
		{"cursor", h + "/.cursor/extensions", false},
	}
	switch r.OS() {
	case Linux:
		d = append(d,
			ExtensionDir{"vscode", "/usr/share/code/resources/app/extensions", true},
			ExtensionDir{"vscode", "/usr/lib/code/extensions", true},
			ExtensionDir{"vscode", "/opt/visual-studio-code/resources/app/extensions", true},
			ExtensionDir{"vscode", "/snap/code/current/usr/share/code/resources/app/extensions", true},
			ExtensionDir{"vscodium", "/usr/share/codium/resources/app/extensions", true},
			ExtensionDir{"cursor", "/usr/share/cursor/resources/app/extensions", true},
			ExtensionDir{"cursor", "/opt/Cursor/resources/app/extensions", true},
		)
	case Darwin:
		for _, a := range MacAppDirs(r) {
			d = append(d,
				ExtensionDir{"vscode", a + "/Visual Studio Code.app/Contents/Resources/app/extensions", true},
				ExtensionDir{"vscode-insiders", a + "/Visual Studio Code - Insiders.app/Contents/Resources/app/extensions", true},
				ExtensionDir{"vscodium", a + "/VSCodium.app/Contents/Resources/app/extensions", true},
				ExtensionDir{"cursor", a + "/Grok Build.app/Contents/Resources/app/extensions", true}, // Cursor since 3.x
				ExtensionDir{"cursor", a + "/Cursor.app/Contents/Resources/app/extensions", true},
			)
		}
	case Windows:
		la := r.DataDir()
		d = append(d,
			ExtensionDir{"vscode", la + "/Programs/Microsoft VS Code/resources/app/extensions", true},
			ExtensionDir{"vscode", "C:/Program Files/Microsoft VS Code/resources/app/extensions", true},
			ExtensionDir{"cursor", la + "/Programs/cursor/resources/app/extensions", true},
		)
	}
	out := d[:0]
	for _, e := range d {
		if fsview.IsAbs(e.Path) {
			e.Path = fsview.Clean(e.Path)
			out = append(out, e)
		}
	}
	return out
}
