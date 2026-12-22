/*
Copyright (c) Facebook, Inc. and its affiliates.

This source code is licensed under the MIT license found in the
LICENSE file in the root directory of this source tree.
*/

// Package main provides a basic tacacs test client for use with tacacs servers and tacquito
package main

import (
	"fmt"
	"os"

	tq "github.com/facebookincubator/tacquito"
)

func acct(c *tq.Client) {
	fmt.Println("execute accounting")
	req := newAcctRequest(*command)
	resp, err := c.Send(req)
	if err != nil {
		fmt.Printf("%v\n", err)
		os.Exit(1)
	}
	printAcctResponse(resp)
}

func newAcctRequest(command string) *tq.Packet {
	if *privLvl < 0 || *privLvl > 15 {
		fmt.Println("invalid priv-lvl, must be between 0 and 15")
		os.Exit(1)
	}
	//nolint:gosec // G115: priv-lvl is range-checked above, the conversion is safe.
	lvl := tq.PrivLvl(*privLvl)
	return tq.NewPacket(
		tq.SetPacketHeader(
			tq.NewHeader(
				tq.SetHeaderVersion(tq.Version{MajorVersion: tq.MajorVersion, MinorVersion: tq.MinorVersionDefault}),
				tq.SetHeaderType(tq.Accounting),
				tq.SetHeaderRandomSessionID(),
				tq.SetUnencryptedFlag(*unencrypted),
			),
		),
		tq.SetPacketBodyUnsafe(
			tq.NewAcctRequest(
				tq.SetAcctRequestFlag(tq.AcctFlagStop),
				tq.SetAcctRequestMethod(tq.AuthenMethodTacacsPlus),
				tq.SetAcctRequestPrivLvl(lvl),
				tq.SetAcctRequestType(tq.AuthenTypeASCII),
				tq.SetAcctRequestService(tq.AuthenServiceLogin),
				tq.SetAcctRequestUser(tq.AuthenUser(*username)),
				tq.SetAcctRequestPort(tq.AuthenPort(*port)),
				tq.SetAcctRequestRemAddr(tq.AuthenRemAddr(*remAddr)),
				tq.SetAcctRequestArgs(tq.Args{"service=shell", tq.Arg("cmd=" + command)}),
			),
		),
	)
}

func printAcctResponse(resp *tq.Packet) {
	var body tq.AcctReply
	if err := tq.Unmarshal(resp.Body, &body); err != nil {
		fmt.Printf("\n%v\n", err)
		os.Exit(1)
	}
	fmt.Printf("\n%+v\n", body)
}
