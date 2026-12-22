/*
 Copyright (c) Meta Platforms, Inc. and affiliates.

 This source code is licensed under the MIT license found in the
 LICENSE file in the root directory of this source tree.
*/

package bcrypt

import (
	"context"
	"testing"

	tq "github.com/facebookincubator/tacquito"
)

type testLogger struct{}

func (testLogger) Infof(ctx context.Context, format string, args ...any)  {}
func (testLogger) Errorf(ctx context.Context, format string, args ...any) {}
func (testLogger) Record(ctx context.Context, r map[string]string, obscure ...string) {
}

type testSecret struct{}

func (testSecret) GetSecret(ctx context.Context, name, group string) ([]byte, error) {
	return []byte("secret"), nil
}

// TestNewPropagatesGetSecret guards against a regression where the package
// New and the per-user New dropped the getSecret dependency, leaving the
// embedded interface nil. In keychain mode (no inline hash) Handle then
// dereferences that nil interface and panics, which is unrecovered in the
// server's per-connection goroutine and takes the whole process down.
func TestNewPropagatesGetSecret(t *testing.T) {
	factory := New(testLogger{}, testSecret{})
	if factory.getSecret == nil {
		t.Fatal("package New dropped the getSecret dependency")
	}

	h, err := factory.New("user", map[string]string{"key": "user", "group": "net"})
	if err != nil {
		t.Fatalf("unexpected error from New: %v", err)
	}
	a, ok := h.(*Authenticator)
	if !ok {
		t.Fatalf("expected *Authenticator, got %T", h)
	}
	if a.getSecret == nil {
		t.Fatal("per-user New dropped the getSecret dependency; keychain-mode Handle would panic")
	}
}

// ensure the interfaces used by the test match the package's expectations.
var (
	_ loggerProvider = testLogger{}
	_ getSecret      = testSecret{}
	_ tq.Handler     = (*Authenticator)(nil)
)
