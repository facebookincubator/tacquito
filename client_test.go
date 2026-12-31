/*
 Copyright (c) Facebook, Inc. and its affiliates.

 This source code is licensed under the MIT license found in the
 LICENSE file in the root directory of this source tree.
*/

package tacquito

import (
	"net"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newTestTCPListener returns a listener on an ephemeral loopback port
func newTestTCPListener(t *testing.T) *net.TCPListener {
	t.Helper()
	addr, err := net.ResolveTCPAddr("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	ln, err := net.ListenTCP("tcp", addr)
	require.NoError(t, err)
	t.Cleanup(func() { ln.Close() })
	return ln
}

// TestSetClientDialerWithLocalAddrInvalid ensures that a local address that was asked for but
// cannot be resolved is an error, rather than a connection from a default local address
func TestSetClientDialerWithLocalAddrInvalid(t *testing.T) {
	// none of these need a name lookup to fail
	tests := []struct {
		name  string
		laddr string
	}{
		{name: "missing port", laddr: "127.0.0.1"},
		{name: "invalid port", laddr: "127.0.0.1:99999"},
		{name: "too many colons", laddr: "::1:0"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ln := newTestTCPListener(t)

			c, err := NewClient(SetClientDialerWithLocalAddr("tcp", ln.Addr().String(), tc.laddr, []byte("fooman")))
			if c != nil {
				c.Close()
			}
			var addrErr *net.AddrError
			assert.ErrorAs(t, err, &addrErr)
			assert.Nil(t, c)

			// a connection made before the error would already be in the accept queue
			require.NoError(t, ln.SetDeadline(time.Now().Add(100*time.Millisecond)))
			conn, err := ln.Accept()
			if conn != nil {
				conn.Close()
			}
			assert.ErrorIs(t, err, os.ErrDeadlineExceeded, "server must not see a connection")
		})
	}
}

// TestSetClientDialerWithLocalAddr ensures that a valid local address, and no local address,
// both still connect
func TestSetClientDialerWithLocalAddr(t *testing.T) {
	tests := []struct {
		name  string
		laddr string
	}{
		{name: "local address set", laddr: "127.0.0.1:0"},
		{name: "local address empty", laddr: ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ln := newTestTCPListener(t)

			c, err := NewClient(SetClientDialerWithLocalAddr("tcp", ln.Addr().String(), tc.laddr, []byte("fooman")))
			require.NoError(t, err)
			defer c.Close()

			require.NoError(t, ln.SetDeadline(time.Now().Add(5*time.Second)))
			conn, err := ln.Accept()
			require.NoError(t, err)
			conn.Close()
		})
	}
}
