//go:build windows

package dockerapi

import (
	"context"
	"net"

	"github.com/Microsoft/go-winio"
)

// dialPipe открывает именованный канал Docker Desktop (\.\pipe\docker_engine).
func dialPipe(ctx context.Context, path string) (net.Conn, error) {
	return winio.DialPipeContext(ctx, path)
}
