package main

import "net"

func bindTunnel(c *net.ListenConfig, dev string) {
	panic("Only loopback testing is supported on macOS")
}
