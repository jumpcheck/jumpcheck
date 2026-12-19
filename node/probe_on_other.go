//go:build probe && !linux

package node

import "errors"

func probeAction(string) error { return errors.New("probes run on Linux") }
