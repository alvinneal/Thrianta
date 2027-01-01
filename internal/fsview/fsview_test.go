package fsview

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

func TestClean(t *testing.T) {
	for in, want := range map[string]string{
		`C:\Users\a\..\b`: "C:/Users/b", "c:/x/": "C:/x", "/home//a/./b": "/home/a/b", "C:": "C:/",
	} {
		if got := Clean(in); got != want {
			t.Errorf("Clean(%q)=%q want %q", in, got, want)
		}
	}
	if !IsAbs("C:/x") || !IsAbs("/x") || IsAbs("x/y") {
		t.Fatal("IsAbs")
	}
	if !HasPrefixDir("/a/b/c", "/a/b") || HasPrefixDir("/a/bc", "/a/b") {
		t.Fatal("HasPrefixDir")
	}
}

func TestRooted(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "C", "Users", "a"), 0o755)
	os.WriteFile(filepath.Join(root, "C", "Users", "a", "f.txt"), []byte("hi"), 0o644)
	os.MkdirAll(filepath.Join(root, "home", "a", "secret"), 0o755)
	r := &Rooted{Root: root, Links: map[string]string{"/home/a/link": "C:/Users/a/f.txt"}, Unreadable: map[string]bool{"/home/a/secret": true}}
	b, err := ReadFile(r, "C:/Users/a/f.txt", 10)
	if err != nil || string(b) != "hi" {
		t.Fatal(err, string(b))
	}
	if _, err := ReadFile(r, "C:/Users/a/f.txt", 1); !errors.Is(err, ErrTooLarge) {
		t.Fatal(err)
	}
	if p, err := r.EvalSymlinks("/home/a/link"); err != nil || p != "C:/Users/a/f.txt" {
		t.Fatal(p, err)
	}
	if st, _ := r.Lstat("/home/a/link"); st.Mode()&fs.ModeSymlink == 0 {
		t.Fatal("lstat link")
	}
	if _, err := r.ReadDir("/home/a/secret"); !errors.Is(err, fs.ErrPermission) {
		t.Fatal(err)
	}
}
