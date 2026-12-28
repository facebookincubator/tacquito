/*
 Copyright (c) Facebook, Inc. and its affiliates.

 This source code is licensed under the MIT license found in the
 LICENSE file in the root directory of this source tree.
*/

package fsnotify

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/facebookincubator/tacquito/cmds/server/loader/yaml"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type nopLogger struct{}

func (nopLogger) Infof(ctx context.Context, format string, args ...any)  {}
func (nopLogger) Errorf(ctx context.Context, format string, args ...any) {}
func (nopLogger) Debugf(ctx context.Context, format string, args ...any) {}

func writeConfig(t *testing.T, path, user string) {
	t.Helper()
	cfg := fmt.Sprintf("secrets: [{name: localhost}]\nusers: [{name: %s}]\n", user)
	require.NoError(t, os.WriteFile(path, []byte(cfg), 0600))
}

func TestWatcherReloads(t *testing.T) {
	tests := []struct {
		name   string
		update func(t *testing.T, path string)
	}{
		{
			name:   "written in place",
			update: func(t *testing.T, path string) { writeConfig(t, path, "after") },
		},
		{
			name: "replaced by a rename",
			update: func(t *testing.T, path string) {
				tmp := filepath.Join(t.TempDir(), "new")
				writeConfig(t, tmp, "after")
				require.NoError(t, os.Rename(tmp, path))
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			path := filepath.Join(t.TempDir(), "tacquito.yaml")
			writeConfig(t, path, "before")

			w := New(ctx, yaml.New(), nopLogger{})
			require.NoError(t, w.Load(path))
			assert.Equal(t, "before", (<-w.Config()).Users[0].Name)

			test.update(t, path)
			select {
			case cfg := <-w.Config():
				assert.Equal(t, "after", cfg.Users[0].Name)
			case <-time.After(5 * time.Second):
				t.Fatal("config was not reloaded")
			}
		})
	}
}
