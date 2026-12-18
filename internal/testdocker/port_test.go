package testdocker

import "testing"

func TestContainerIDSkipsPullProgress(t *testing.T) {
	for name, out := range map[string]string{
		"cached image": "0f7d7f765cbe\n",
		"pulled image": "Unable to find image 'postgres:16-alpine' locally\n16-alpine: Pulling from library/postgres\nStatus: Downloaded newer image for postgres:16-alpine\n0f7d7f765cbe\n",
	} {
		if got := ContainerID([]byte(out)); got != "0f7d7f765cbe" {
			t.Errorf("%s: ContainerID = %q", name, got)
		}
	}
}
