package clip

import (
	"context"
	"runtime"
	"testing"
	"time"
)

func TestHash(t *testing.T) {
	if got := Hash("abc"); got != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Fatalf("Hash = %s", got)
	}
}

// TestRoundTripAndClear uses the real clipboard; the previous contents are
// restored afterwards.
func TestRoundTripAndClear(t *testing.T) {
	if runtime.GOOS != "darwin" {
		if err := Copy(context.Background(), "x"); err != ErrUnsupported {
			t.Fatalf("err = %v, want ErrUnsupported", err)
		}
		return
	}
	ctx := context.Background()
	prev, err := Paste(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = Copy(ctx, prev) })

	const v = "clip-test-value-0123"
	if err := Copy(ctx, v); err != nil {
		t.Fatal(err)
	}
	if got, _ := Paste(ctx); got != v {
		t.Fatalf("Paste = %q, want %q", got, v)
	}

	// Different value on the clipboard: must not clear.
	cleared, err := ClearIfMatches(ctx, Hash("something else"), 10*time.Millisecond)
	if err != nil || cleared {
		t.Fatalf("cleared = %v, err = %v; want false, nil", cleared, err)
	}
	if got, _ := Paste(ctx); got != v {
		t.Fatalf("clipboard changed unexpectedly: %q", got)
	}

	// Matching value: must clear.
	cleared, err = ClearIfMatches(ctx, Hash(v), 10*time.Millisecond)
	if err != nil || !cleared {
		t.Fatalf("cleared = %v, err = %v; want true, nil", cleared, err)
	}
	if got, _ := Paste(ctx); got != "" {
		t.Fatalf("clipboard not empty: %q", got)
	}

	// Cancelled context returns before the delay.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := ClearIfMatches(cctx, Hash(v), time.Hour); err == nil {
		t.Fatal("expected context error")
	}
}
