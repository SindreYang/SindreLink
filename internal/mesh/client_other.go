//go:build !linux

package mesh

import "context"

func LocalClientSupported() bool { return false }

func JoinManagedClient(context.Context, ClientConfig, string) error { return ErrLocalService }
