package mesh

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestCodeShape(t *testing.T) {
	for range 128 {
		code, err := randomCode()
		if err != nil || len(code) != 6 {
			t.Fatalf("code format: %v", err)
		}
		for _, c := range code {
			if c < '0' || c > '9' {
				t.Fatal("code contains a non-decimal character")
			}
		}
	}
}

func TestWrongCodesDoNotInvalidate(t *testing.T) {
	now := time.Unix(1, 0)
	i := newInvites(func() time.Time { return now }, func() (string, error) { return "000023", nil })
	code, expiry, err := i.Issue()
	if code != "000023" || expiry != now.Add(5*time.Minute) || err != nil {
		t.Fatal("could not issue a six-digit invite with leading zeros")
	}
	for _, wrong := range []string{"23", "000024", "000024", "000024", "００００２３"} {
		if err := i.Redeem(wrong); err != ErrInvalidInvite {
			t.Fatalf("wrong code returned %v", err)
		}
	}
	if err := i.Redeem(code); err != nil {
		t.Fatalf("correct code must still work: %v", err)
	}
	if err := i.Redeem(code); err != ErrInvalidInvite {
		t.Fatalf("code was not consumed: %v", err)
	}
}

func TestThrottleRecoversWithoutInvalidating(t *testing.T) {
	now := time.Unix(1, 0)
	i := newInvites(func() time.Time { return now }, func() (string, error) { return "000023", nil })
	code, _, _ := i.Issue()
	for range retryBurst {
		if err := i.Redeem("000024"); err != ErrInvalidInvite {
			t.Fatalf("unexpected error: %v", err)
		}
	}
	if err := i.Redeem(code); err != ErrTryLater {
		t.Fatalf("expected request pacing, got %v", err)
	}
	now = now.Add(retryInterval)
	if err := i.Redeem(code); err != nil {
		t.Fatalf("correct code should still work: %v", err)
	}
}

func TestExpirationAndReplacement(t *testing.T) {
	now := time.Unix(1, 0)
	codes := []string{"000023", "000023", "000024"}
	i := newInvites(func() time.Time { return now }, func() (string, error) {
		if len(codes) == 0 {
			return "", errors.New("entropy unavailable")
		}
		code := codes[0]
		codes = codes[1:]
		return code, nil
	})
	old, _, _ := i.Issue()
	code, expiry, err := i.Issue()
	if err != nil || code != "000024" || i.Redeem(old) != ErrInvalidInvite {
		t.Fatal("a replacement must invalidate the old invite")
	}
	if _, _, err := i.Issue(); err == nil || i.code != code || i.expires != expiry {
		t.Fatal("failed generation must preserve the active invite")
	}
	now = expiry
	if err := i.Redeem(code); err != ErrInvalidInvite {
		t.Fatalf("equal to expiry must be invalid: %v", err)
	}
}

func TestConcurrentRedeemOneWinner(t *testing.T) {
	i := NewInvites()
	code, _, err := i.Issue()
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var successes atomic.Int32
	for range 64 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if i.Redeem(code) == nil {
				successes.Add(1)
			}
		}()
	}
	wg.Wait()
	if successes.Load() != 1 {
		t.Fatalf("expected exactly one successful redemption, got %d", successes.Load())
	}
}
