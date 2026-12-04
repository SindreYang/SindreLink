//go:build !linux && !windows

package mesh

import "context"

func ManagedProfile(string) (ClientConfig, error) { return ClientConfig{}, ErrLocalService }

func JoinManagedClient(context.Context, ClientConfig, string) error { return ErrLocalService }

func ManagedDiagnostics(context.Context, ClientConfig) (Diagnostics, error) {
	return Diagnostics{}, ErrLocalService
}
