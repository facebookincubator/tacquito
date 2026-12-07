/*
 Copyright (c) Facebook, Inc. and its affiliates.

 This source code is licensed under the MIT license found in the
 LICENSE file in the root directory of this source tree.
*/

package stringy

import (
	"fmt"
	"io"
	"log"
	"testing"

	tq "github.com/facebookincubator/tacquito"
	"github.com/facebookincubator/tacquito/cmds/server/config"

	"github.com/stretchr/testify/assert"
)

func TestCommandMatchIsAnchored(t *testing.T) {
	tests := []struct {
		name    string
		match   string
		cmdArgs []string
		want    tq.AuthorStatus
	}{
		{
			name:    "first alternative exact",
			match:   "/opt/device/safe|/opt/device/logs",
			cmdArgs: []string{"/opt/device/safe"},
			want:    tq.AuthorStatusPassAdd,
		},
		{
			name:    "second alternative exact",
			match:   "/opt/device/safe|/opt/device/logs",
			cmdArgs: []string{"/opt/device/logs"},
			want:    tq.AuthorStatusPassAdd,
		},
		{
			name:    "first alternative with appended args",
			match:   "/opt/device/safe|/opt/device/logs",
			cmdArgs: []string{"/opt/device/safe", "-exec", "/usr/bin/sh", "-c", "id", "{}", "+"},
			want:    tq.AuthorStatusFail,
		},
		{
			name:    "second alternative with prepended args",
			match:   "/opt/device/safe|/opt/device/logs",
			cmdArgs: []string{"/", "-exec", "/usr/bin/sh", "-c", "id", "{}", "+", "/opt/device/logs"},
			want:    tq.AuthorStatusFail,
		},
		{
			name:    "pre-anchored alternation with appended args",
			match:   "^/opt/device/safe|/opt/device/logs$",
			cmdArgs: []string{"/opt/device/safe", "-exec", "/usr/bin/sh", "-c", "id", "{}", "+"},
			want:    tq.AuthorStatusFail,
		},
		{
			name:    "empty alternative does not match everything",
			match:   "echo FOUND || echo MISSING",
			cmdArgs: []string{"sudo", "reboot"},
			want:    tq.AuthorStatusFail,
		},
		{
			name:    "escaped pipes match literally",
			match:   `echo FOUND \|\| echo MISSING`,
			cmdArgs: []string{"echo", "FOUND", "||", "echo", "MISSING"},
			want:    tq.AuthorStatusPassAdd,
		},
		{
			name:    "grouped alternation",
			match:   "loopback (facility|terminal|none)",
			cmdArgs: []string{"loopback", "none"},
			want:    tq.AuthorStatusPassAdd,
		},
		{
			name:    "grouped alternation with appended args",
			match:   "loopback (facility|terminal|none)",
			cmdArgs: []string{"loopback", "none;", "reboot"},
			want:    tq.AuthorStatusFail,
		},
		{
			name:    "pre-anchored pattern",
			match:   "^cat.*$",
			cmdArgs: []string{"cat", "/etc/hosts"},
			want:    tq.AuthorStatusPassAdd,
		},
		{
			name:    "unanchored pattern does not match a substring",
			match:   "cat.*",
			cmdArgs: []string{"/etc/some_folder/file_name_contains_cat.sh"},
			want:    tq.AuthorStatusFail,
		},
		{
			name:    "unbalanced parenthesis fails closed",
			match:   "/opt/device/safe)|(/opt/device/logs",
			cmdArgs: []string{"/opt/device/safe", "-exec", "/usr/bin/sh", "-c", "id", "{}", "+"},
			want:    tq.AuthorStatusFail,
		},
		{
			name:    "invalid regex fails closed",
			match:   "/opt/device/safe(",
			cmdArgs: []string{"/opt/device/safe("},
			want:    tq.AuthorStatusFail,
		},
	}
	for _, enableV2 := range []bool{false, true} {
		s := New(NewDefaultLogger(), EnableCmdV2(enableV2))
		for _, tt := range tests {
			t.Run(fmt.Sprintf("v2=%v/%s", enableV2, tt.name), func(t *testing.T) {
				h, err := s.New(config.User{
					Name:     "operator",
					Commands: []config.Command{{Name: "find", Match: []string{tt.match}, Action: config.PERMIT}},
				})
				if !assert.NoError(t, err) {
					return
				}
				args := tq.Args{"service=shell", "cmd=find"}
				for _, arg := range tt.cmdArgs {
					args = append(args, tq.Arg("cmd-arg="+arg))
				}
				resp := &mockedResponse{}
				h.Handle(resp, newAuthorRequest("operator", args))
				assert.Equal(t, tt.want, resp.got.Status)
			})
		}
	}
}

func BenchmarkCommandMatch(b *testing.B) {
	quiet := log.New(io.Discard, "", 0)
	s := New(DefaultLogger{ErrorLogger: quiet, InfoLogger: quiet, DebugLogger: quiet}, EnableCmdV2(true))
	h, err := s.New(config.User{
		Name: "operator",
		Commands: []config.Command{
			{Name: "show", Match: []string{"interfaces? .*", "version", "(ip|ipv6) route .*"}, Action: config.PERMIT},
		},
	})
	if err != nil {
		b.Fatal(err)
	}
	req := newAuthorRequest("operator", tq.Args{"service=shell", "cmd=show", "cmd-arg=ipv6", "cmd-arg=route", "cmd-arg=summary"})
	resp := &mockedResponse{}
	for b.Loop() {
		h.Handle(resp, req)
	}
}
