/*
 Copyright (c) Facebook, Inc. and its affiliates.

 This source code is licensed under the MIT license found in the
 LICENSE file in the root directory of this source tree.
*/

package handlers

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	tq "github.com/facebookincubator/tacquito"
	"github.com/facebookincubator/tacquito/cmds/server/config"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type nopLogger struct{}

func (nopLogger) Infof(ctx context.Context, format string, args ...any)              {}
func (nopLogger) Errorf(ctx context.Context, format string, args ...any)             {}
func (nopLogger) Debugf(ctx context.Context, format string, args ...any)             {}
func (nopLogger) Record(ctx context.Context, r map[string]string, obscure ...string) {}
func (nopLogger) Set(ctx context.Context, _ map[string]string, _ ...tq.ContextKey) context.Context {
	return ctx
}

func authorHeader(seqNo int) *tq.Header {
	return tq.NewHeader(
		tq.SetHeaderVersion(tq.Version{MajorVersion: tq.MajorVersion, MinorVersion: tq.MinorVersionDefault}),
		tq.SetHeaderType(tq.Authorize),
		tq.SetHeaderSeqNo(seqNo),
		tq.SetHeaderSessionID(12345),
	)
}

// mockResponse passes replies to the registered writers, as the server's response does
type mockResponse struct {
	ctx     context.Context
	writers []tq.Writer
}

func (r *mockResponse) Reply(v tq.EncoderDecoder) (int, error) {
	b, err := v.MarshalBinary()
	if err != nil {
		return 0, err
	}
	p := tq.NewPacket(
		tq.SetPacketHeader(authorHeader(2)),
		tq.SetPacketBody(b),
	)
	return r.Write(p)
}

func (r *mockResponse) ReplyWithContext(ctx context.Context, v tq.EncoderDecoder, writers ...tq.Writer) (int, error) {
	r.Context(ctx)
	r.writers = append(r.writers, writers...)
	return r.Reply(v)
}

func (r *mockResponse) Write(p *tq.Packet) (int, error) {
	b, err := p.MarshalBinary()
	if err != nil {
		return 0, err
	}
	for _, w := range r.writers {
		w.Write(r.ctx, b)
	}
	return len(b), nil
}

func (r *mockResponse) Next(next tq.Handler)        {}
func (r *mockResponse) RegisterWriter(w tq.Writer)  { r.writers = append(r.writers, w) }
func (r *mockResponse) Context(ctx context.Context) { r.ctx = ctx }

func TestSpanClosesConnectionAfterRequest(t *testing.T) {
	listener, err := net.Listen("tcp6", "[::1]:0")
	require.NoError(t, err)
	defer listener.Close()

	type result struct {
		data []byte
		err  error
	}
	spanned := make(chan result, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			spanned <- result{err: err}
			return
		}
		defer conn.Close()
		conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		// ReadAll only returns without an error once the span closes its side
		data, err := io.ReadAll(conn)
		spanned <- result{data: data, err: err}
	}()

	body, err := tq.NewAuthorRequest(
		tq.SetAuthorRequestMethod(tq.AuthenMethodTacacsPlus),
		tq.SetAuthorRequestPrivLvl(tq.PrivLvlUser),
		tq.SetAuthorRequestType(tq.AuthenTypeASCII),
		tq.SetAuthorRequestService(tq.AuthenServiceLogin),
		tq.SetAuthorRequestUser("user"),
		tq.SetAuthorRequestArgs(tq.Args{"service=shell", "cmd=show"}),
	).MarshalBinary()
	require.NoError(t, err)
	request := tq.Request{
		Header:  *authorHeader(1),
		Body:    body,
		Context: context.Background(),
	}
	request.Header.Length = uint32(len(body))

	users := config.New().New(map[string]*config.AAA{"user": config.NewAAA()})
	span := NewSpan(nopLogger{}).New(context.Background(), users, map[string]string{"destination": listener.Addr().String()})
	span.Handle(&mockResponse{ctx: request.Context}, request)

	got := <-spanned
	require.NoError(t, got.err, "span connection was not closed after the request")
	// both the request and the reply reach the span destination
	assert.Greater(t, len(got.data), 2*tq.MaxHeaderLength+len(body))
	assert.Contains(t, string(got.data), "authorization denied")
}
