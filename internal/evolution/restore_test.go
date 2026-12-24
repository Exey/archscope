package evolution

import (
	"os/exec"
	"testing"
)

func TestRememberHead(t *testing.T) {
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	run("init", "-q", "-b", "work")
	run("commit", "-q", "--allow-empty", "-m", "one")
	restore := RememberHead(dir)
	run("checkout", "-q", "--detach")
	restore(func(string) {})
	if got, _ := git(dir, "symbolic-ref", "--short", "HEAD"); got != "work" {
		t.Errorf("after a detached review HEAD = %q, want work", got)
	}
}
