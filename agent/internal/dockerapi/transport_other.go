//go:build !windows

package dockerapi

import (
	"context"
	"errors"
	"net"
)

// dialPipe: именованные каналы есть только в Windows.
func dialPipe(_ context.Context, _ string) (net.Conn, error) {
	return nil, errors.New("npipe:// поддерживается только в Windows")
}
