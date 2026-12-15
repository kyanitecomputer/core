// SPDX-License-Identifier: Apache-2.0 OR MIT

package fsm

import (
	"testing"

	"src.kyanite.computer/core/testkit/golden"
)

func doorLabeler() Labeler[state, trigger] {
	return Labeler[state, trigger]{
		State: func(s state) string {
			switch s {
			case closed:
				return "closed"
			case open:
				return "open"
			case locked:
				return "locked"
			}
			return "?"
		},
		Trigger: func(t trigger) string {
			switch t {
			case openT:
				return "open"
			case closeT:
				return "close"
			case lockT:
				return "lock"
			case unlockT:
				return "unlock"
			case knockT:
				return "knock"
			}
			return "?"
		},
	}
}

func powerLabeler() Labeler[pstate, ptrig] {
	return Labeler[pstate, ptrig]{
		State: func(s pstate) string {
			switch s {
			case off:
				return "off"
			case on:
				return "on"
			case idle:
				return "idle"
			case active:
				return "active"
			case fault:
				return "fault"
			}
			return "?"
		},
		Trigger: func(t ptrig) string {
			switch t {
			case power:
				return "power"
			case shutdown:
				return "shutdown"
			case activate:
				return "activate"
			case deactivate:
				return "deactivate"
			case reset:
				return "reset"
			}
			return "?"
		},
	}
}

func TestExportGolden(t *testing.T) {
	var trace []string
	door := doorConfig(t, &trace)
	power := buildPower(t, &trace)

	golden.CheckString(t, "door.mmd", door.Mermaid(doorLabeler()))
	golden.CheckString(t, "door.dot", door.DOT(doorLabeler()))
	golden.CheckString(t, "power.mmd", power.Mermaid(powerLabeler()))
	golden.CheckString(t, "power.dot", power.DOT(powerLabeler()))
}
