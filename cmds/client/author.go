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
	"strings"

	tq "github.com/facebookincubator/tacquito"
)

func author(c *tq.Client) {
	fmt.Println("execute authorization")
	req := newAuthorRequest(*command)
	resp, err := c.Send(req)
	if err != nil {
		fmt.Printf("%v\n", err)
		os.Exit(1)
	}
	printAuthorResponse(resp)
}

func newAuthorRequest(command string) *tq.Packet {
	if *privLvl < 0 || *privLvl > 15 {
		fmt.Println("invalid priv-lvl, must be between 0 and 15")
		os.Exit(1)
	}
	//nolint:gosec // G115: priv-lvl is range-checked above, the conversion is safe.
	lvl := tq.PrivLvl(*privLvl)
	// Split the command the same way a shell would; quoting is not
	// supported. The first word becomes cmd, the rest cmd-args.
	args := tq.Args{"service=shell"}
	if fields := strings.Fields(command); len(fields) > 0 {
		args = append(args, tq.Arg("cmd="+fields[0]))
		for _, a := range fields[1:] {
			args = append(args, tq.Arg("cmd-arg="+a))
		}
	}
	return tq.NewPacket(
		tq.SetPacketHeader(
			tq.NewHeader(
				tq.SetHeaderVersion(tq.Version{MajorVersion: tq.MajorVersion, MinorVersion: tq.MinorVersionDefault}),
				tq.SetHeaderType(tq.Authorize),
				tq.SetHeaderRandomSessionID(),
				tq.SetUnencryptedFlag(*unencrypted),
			),
		),
		tq.SetPacketBodyUnsafe(
			tq.NewAuthorRequest(
				tq.SetAuthorRequestMethod(tq.AuthenMethodTacacsPlus),
				tq.SetAuthorRequestPrivLvl(lvl),
				tq.SetAuthorRequestType(tq.AuthenTypeASCII),
				tq.SetAuthorRequestService(tq.AuthenServiceLogin),
				tq.SetAuthorRequestUser(tq.AuthenUser(*username)),
				tq.SetAuthorRequestPort(tq.AuthenPort(*port)),
				tq.SetAuthorRequestRemAddr(tq.AuthenRemAddr(*remAddr)),
				tq.SetAuthorRequestArgs(args),
			),
		),
	)
}

func printAuthorResponse(resp *tq.Packet) {
	var body tq.AuthorReply
	if err := tq.Unmarshal(resp.Body, &body); err != nil {
		fmt.Printf("\n%v\n", err)
		os.Exit(1)
	}
	fmt.Printf("\n%+v\n", body)
}
