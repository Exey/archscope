package constructs

import (
	"strings"
	"testing"
)

// Each cancel is judged on its own: handed back, stored, passed on or called is fine,
// whatever the other sites in the file do. context.WithoutCancel creates nothing to cancel.
func TestContextCancelPerSite(t *testing.T) {
	src := strings.Split(`package s

func final(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), d)
}

func (s *S) init() {
	s.readersCtx, s.stopReaders = context.WithCancel(context.Background())
}

func (s *S) close() { s.stopReaders() }

func read(ctx context.Context) {
	readCtx, cancelRead := context.WithCancel(ctx)
	stop := context.AfterFunc(other, cancelRead)
}

func gen(ctx context.Context) {
	c, cancel := context.WithCancelCause(context.WithoutCancel(ctx))
	cancel(errLost)
	bg := context.WithoutCancel(ctx)
}

func leak(ctx context.Context) {
	c, _ := context.WithTimeout(ctx, d)
}

func leak2(ctx context.Context) {
	c, forgotten := context.WithCancel(ctx)
	use(c)
}
`, "\n")
	var lines []int
	for _, r := range mlRules {
		if r.id == "go.context_cancel" {
			for _, f := range r.detect("/x/s.go", src) {
				lines = append(lines, f.Line)
			}
		}
	}
	if len(lines) != 2 || !strings.Contains(src[lines[0]-1], "c, _ :=") || !strings.Contains(src[lines[1]-1], "forgotten") {
		t.Errorf("want only the two real leaks, got lines %v", lines)
	}
}
