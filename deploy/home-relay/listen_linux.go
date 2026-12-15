package main

import (
	"net"
	"syscall"
)

func bindTunnel(c *net.ListenConfig, dev string) {
	c.Control = func(network, address string, raw syscall.RawConn) error {
		var err error
		if e := raw.Control(func(fd uintptr) {
			err = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, dev)
		}); e != nil {
			return e
		}
		return err
	}
}
