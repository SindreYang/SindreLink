// Package mesh contains enrollment primitives shared by future mesh providers.
package mesh

import (
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"math/big"
	"sync"
	"time"
)

const (
	inviteTTL     = 5 * time.Minute
	retryInterval = time.Second
	retryBurst    = 12
)

var (
	ErrInvalidInvite = errors.New("invalid, expired or used invite")
	ErrTryLater      = errors.New("too many requests; try again shortly")
)

// Invites owns the one pending code for one server process. It is not a device
// credential or a mesh provider. Restarts invalidate unredeemed codes.
type Invites struct {
	mu       sync.Mutex
	now      func() time.Time
	generate func() (string, error)

	code    string
	expires time.Time
	refill  time.Time
	credits int
}

func NewInvites() *Invites {
	return newInvites(time.Now, randomCode)
}

func newInvites(now func() time.Time, generate func() (string, error)) *Invites {
	return &Invites{now: now, generate: generate, credits: retryBurst, refill: now()}
}

func randomCode() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1000000))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%06d", n.Int64()), nil
}

// Issue replaces the pending code only on success. The caller must authenticate
// the administrator before issuing a code. It must not log the returned code.
func (i *Invites) Issue() (string, time.Time, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	for range 8 {
		code, err := i.generate()
		if err != nil {
			return "", time.Time{}, err
		}
		// Do not make the immediately previous code valid again by coincidence.
		if code == i.code {
			continue
		}
		i.code, i.expires = code, i.now().Add(inviteTTL)
		return code, i.expires, nil
	}
	return "", time.Time{}, errors.New("could not rotate invite")
}

// Redeem consumes a valid code at most once, even across concurrent submissions.
// Wrong guesses never invalidate an invite or lock a device. A bounded,
// process-wide request budget applies briefly regardless of client identity.
func (i *Invites) Redeem(code string) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	now := i.now()
	if elapsed := now.Sub(i.refill); elapsed >= retryInterval {
		i.credits = min(retryBurst, i.credits+int(min(elapsed/retryInterval, retryBurst)))
		i.refill = now.Add(-(elapsed % retryInterval))
	}
	if i.credits == 0 {
		return ErrTryLater
	}
	i.credits--
	if !now.Before(i.expires) || len(code) != 6 || subtle.ConstantTimeCompare([]byte(code), []byte(i.code)) != 1 {
		return ErrInvalidInvite
	}
	i.expires = time.Time{}
	return nil
}
