// Package testdocker supports tests that start their own containers with the
// docker CLI. Production code must not import it.
package testdocker

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// PublishedPort returns the host address ("127.0.0.1:NNNNN") Docker published
// for a container port. Right after `docker run --detach` the mapping can be
// briefly unreadable, so it asks again until ctx ends. A container that no
// longer exists fails at once. The error carries Docker's own output.
func PublishedPort(ctx context.Context, container, port string) (string, error) {
	for {
		out, err := exec.CommandContext(ctx, "docker", "port", container, port).CombinedOutput()
		text := strings.TrimSpace(string(out))
		if err == nil && text != "" {
			address, _, _ := strings.Cut(text, "\n")
			return strings.TrimSpace(address), nil
		}
		if strings.Contains(text, "No such container") {
			return "", fmt.Errorf("docker port %s %s: %v: %s", container, port, err, text)
		}
		select {
		case <-ctx.Done():
			return "", fmt.Errorf("docker port %s %s: %v: %s (%w)", container, port, err, text, ctx.Err())
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// ContainerID returns the ID that `docker run --detach` printed: the last
// non-empty line of its output. When the image is not present yet, Docker
// prints the pull progress first, so the whole output is not the ID.
func ContainerID(out []byte) string {
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	return strings.TrimSpace(lines[len(lines)-1])
}
