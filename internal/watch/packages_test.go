package watch

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestGets(t *testing.T) {
	dir := slashes(t.TempDir())
	os.MkdirAll(filepath.FromSlash(dir+"/node_modules/.bin"), 0o700)
	os.MkdirAll(filepath.FromSlash(dir+"/src"), 0o700)
	os.WriteFile(filepath.FromSlash(dir+"/node_modules/.bin/tsc"), nil, 0o700)
	os.WriteFile(filepath.FromSlash(dir+"/package.json"), []byte("{}"), 0o600)
	npm := func(l ...string) Get { return Get{Type: "npm", Specs: l} }
	py := func(l ...string) Get { return Get{Type: "pypi", Specs: l} }
	project := func(lock ...string) Get { return Get{Type: "npm", Dir: dir, Locks: lock, Names: "package.json"} }
	npmLock := project("npm-shrinkwrap.json", "package-lock.json")
	os.WriteFile(filepath.FromSlash(dir+"/pyproject.toml"), nil, 0o600)
	python := func(lock string) Get {
		return Get{Type: "pypi", Dir: dir, Locks: []string{lock}, Names: "pyproject.toml"}
	}
	for command, want := range map[string][]Get{
		"npm install left-pad@1.3.0 @a/b":                        {npm("left-pad@1.3.0", "@a/b")},
		"npm i -D --registry https://x.example x":                {npm("x")},
		"npm -w site add x && pnpm add -w y":                     {npm("x"), npm("y")},
		"sudo npm install -g x":                                  {npm("x")},
		"cd src && npm ci":                                       {npmLock},
		"npm install; yarn; pnpm i; bun install":                 {npmLock, project("yarn.lock"), project("pnpm-lock.yaml"), project("bun.lock")},
		"yarn global add x; bun add y":                           {npm("x"), npm("y")},
		"npx -y x@latest --flag y":                               {npm("x@latest")},
		"npx -p a -p b run-it":                                   {npm("a", "b")},
		"npx tsc; npm test; npm run build; yarn build":           nil,
		"npm exec -- x y; pnpm dlx z; bunx q":                    {npm("x"), npm("z"), npm("q")},
		"npm create vite@latest app; npm init @s/t":              {npm("create-vite@latest"), npm("@s/create-t")},
		"npm create @s@1.0.0":                                    {npm("@s/create@1.0.0")},
		"node /usr/lib/npm-cli.js install x":                     {npm("x")},
		"pip3 install -U 'x[a]==1.0' y":                          {py("x[a]==1.0", "y")},
		"python3.12 -m pip install x":                            {py("x")},
		"pip install -i https://x.example/s x -r r.txt -c c.txt": {{Type: "pypi", Specs: []string{"x"}, Files: []string{dir + "/r.txt"}}},
		"uv add x; uv pip install y; uv tool run z a":            {py("x"), py("y"), py("z")},
		"uvx --from x y; uvx --with a,b c":                       {py("x"), py("c", "a", "b")},
		"cd src; uv sync; poetry install -C ..; poetry show":     {python("uv.lock"), python("poetry.lock")},
		"cd /; uv run --with x main.py; uv run main.py":          {py("x")},
		"pipx install x; pipx inject x y; poetry add z":          {py("x"), py("y"), py("z")},
		"sh -c 'npm install x'":                                  {npm("x")},
		"X=x; npm install $X":                                    {npm("x")},
		"npm view x; pip show y; echo npm install z":             nil,
	} {
		in, _ := json.Marshal(map[string]string{"command": command})
		_, got, err := Ask(Call{Tool: "Bash", Input: in, Cwd: dir, Home: "/home/u"}, Memory{})
		if err != nil || fmt.Sprint(got.Gets) != fmt.Sprint(want) {
			t.Errorf("%s: %v %v, want %v", command, got.Gets, err, want)
		}
	}
}
