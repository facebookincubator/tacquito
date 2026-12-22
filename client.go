/*
 Copyright (c) Facebook, Inc. and its affiliates.

 This source code is licensed under the MIT license found in the
 LICENSE file in the root directory of this source tree.
*/

package tacquito

import (
	"fmt"
	"net"
)

// ClientOption is a setter type for Client
type ClientOption func(c *Client) error

// SetClientAllowUnencrypted controls whether the client accepts plaintext replies.
func SetClientAllowUnencrypted(v bool) ClientOption {
	return func(c *Client) error {
		c.allowUnencrypted = v
		if c.crypter != nil {
			c.crypter.allowUnencrypted = v
		}
		return nil
	}
}

// SetClientDialer see net.ResolveTCPAddr for details, this follows
// the same input requirements for network and address.  It will then use net.DialTCP
// with a nil source addr and a constructed TCPAddr from the provided network and address.
// A secret for the connection must also be provided.
func SetClientDialer(network, address string, secret []byte) ClientOption {
	return func(c *Client) error {
		tcpAddr, err := net.ResolveTCPAddr(network, address)
		if err != nil {
			return err
		}
		conn, err := net.DialTCP(network, nil, tcpAddr)
		if err != nil {
			return err
		}
		c.crypter = newCrypter(secret, conn, false, false, c.allowUnencrypted)
		return nil
	}
}

// SetClientWithConn uses an existing connection to create a [ClientOption].
// This is useful for cases where a custom connection is required.
// A secret for the connection must also be provided.
func SetClientWithConn(conn *net.TCPConn, secret []byte) ClientOption {
	return func(c *Client) error {
		c.crypter = newCrypter(secret, conn, false, false, c.allowUnencrypted)
		return nil
	}
}

// SetClientDialerWithLocalAddr see net.ResolveTCPAddr for details, this follows
// the same input requirements for network and address.  raddr is the destination tcp address
// to dial to, and laddr is the client address to dial from, if set to an empty string, then
// the function will fall back to DialTCP's default selection of a local interface
// with a nil source addr and a constructed TCPAddr from the provided network and address.
// A secret for the connection must also be provided.
// if laddr is not set, then SetClientDialer is used
func SetClientDialerWithLocalAddr(network, raddr, laddr string, secret []byte) ClientOption {
	return func(c *Client) error {
		if laddr == "" {
			return SetClientDialer(network, raddr, secret)(c)
		}
		localAddr, err := net.ResolveTCPAddr(network, laddr)
		if err != nil {
			fmt.Printf("unable to assign local address %v:%v, a default address will be chosen", laddr, err)
		}
		tcpAddr, err := net.ResolveTCPAddr(network, raddr)
		if err != nil {
			return err
		}
		conn, err := net.DialTCP(network, localAddr, tcpAddr)
		if err != nil {
			return err
		}
		c.crypter = newCrypter(secret, conn, false, false, c.allowUnencrypted)
		return nil
	}
}

// NewClient creates a new client
func NewClient(opts ...ClientOption) (*Client, error) {
	c := &Client{}
	defaults := []ClientOption{}
	opts = append(defaults, opts...)
	for _, opt := range opts {
		if err := opt(c); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// Client base client implementation for server/client communication
type Client struct {
	crypter *crypter
	// permits plaintext TACACS+ packets on non-TLS connections. This is meant only for testing and should not be enabled for production usecases
	allowUnencrypted bool
}

// Send sends a packet to the server and decodes the response.  If multiple packet exchanges are
// necessary, the caller will need to call this method repeatedly to achieve the desired
// result.
func (c *Client) Send(p *Packet) (*Packet, error) {
	_, err := c.crypter.write(p)
	if err != nil {
		return nil, err
	}
	return c.crypter.read()

}

// SendOnly sends a packet to the server. It does not decode the response.
func (c *Client) SendOnly(p *Packet) error {
	_, err := c.crypter.write(p)
	if err != nil {
		return err
	}
	return nil
}

// Close ...
func (c *Client) Close() error {
	return c.crypter.Close()
}
