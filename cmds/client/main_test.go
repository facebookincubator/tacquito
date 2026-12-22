/*
Copyright (c) Facebook, Inc. and its affiliates.

This source code is licensed under the MIT license found in the
LICENSE file in the root directory of this source tree.
*/

// Package main provides a basic tacacs test client for use with tacacs servers and tacquito
package main

import (
	"testing"

	tq "github.com/facebookincubator/tacquito"
)

func TestUnencryptedFlagOnRequests(t *testing.T) {
	*username = "ro-user"
	*privLvl = 15
	*port = "tty0"
	*remAddr = "devvm2515"
	t.Cleanup(func() { *unencrypted = false })

	*unencrypted = false
	if p := newPAPRequest("cisco"); p.Header.Flags.Has(tq.UnencryptedFlag) {
		t.Errorf("pap request has unencrypted flag without --unencrypted")
	}
	for _, s := range newASCIIAuthenSequence("cisco") {
		if s.packet.Header.Flags.Has(tq.UnencryptedFlag) {
			t.Errorf("ascii request has unencrypted flag without --unencrypted")
		}
	}

	*unencrypted = true
	if p := newPAPRequest("cisco"); !p.Header.Flags.Has(tq.UnencryptedFlag) {
		t.Errorf("pap request missing unencrypted flag with --unencrypted")
	}
	for _, s := range newASCIIAuthenSequence("cisco") {
		if !s.packet.Header.Flags.Has(tq.UnencryptedFlag) {
			t.Errorf("ascii request missing unencrypted flag with --unencrypted")
		}
	}
}

func TestUnencryptedFlagOnAcctRequests(t *testing.T) {
	*username = "ro-user"
	*privLvl = 15
	*port = "tty0"
	*remAddr = "devvm2515"
	*command = "conf t"
	t.Cleanup(func() { *unencrypted = false; *command = "" })

	*unencrypted = false
	if p := newAcctRequest("conf t"); p.Header.Flags.Has(tq.UnencryptedFlag) {
		t.Errorf("acct request has unencrypted flag without --unencrypted")
	}

	*unencrypted = true
	if p := newAcctRequest("conf t"); !p.Header.Flags.Has(tq.UnencryptedFlag) {
		t.Errorf("acct request missing unencrypted flag with --unencrypted")
	}
}

func TestUnencryptedFlagOnAuthorRequests(t *testing.T) {
	*username = "ro-user"
	*privLvl = 15
	*port = "tty0"
	*remAddr = "devvm2515"
	*command = "conf t"
	t.Cleanup(func() { *unencrypted = false; *command = "" })

	*unencrypted = false
	if p := newAuthorRequest("conf t"); p.Header.Flags.Has(tq.UnencryptedFlag) {
		t.Errorf("author request has unencrypted flag without --unencrypted")
	}

	*unencrypted = true
	if p := newAuthorRequest("conf t"); !p.Header.Flags.Has(tq.UnencryptedFlag) {
		t.Errorf("author request missing unencrypted flag with --unencrypted")
	}
}
