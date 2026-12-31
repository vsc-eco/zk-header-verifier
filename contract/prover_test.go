package main

import (
	"strings"
	"testing"
	"time"

	"zk-header-verifier/sdk"
)

const (
	prover   = "did:pkh:eip155:1:0x03363f18e1009c82b8A7797b7b806F022F00F7bf"
	stranger = "did:pkh:eip155:1:0x44bf852a08011FDC8a9e9e5F11DBF524198dD977"
)

// callText is call with a plain text payload.
func callText(f func(*string) *string, payload string) (msg string) {
	defer func() {
		if r := recover(); r != nil {
			if msg, _ = r.(string); msg == "" {
				msg = "abort"
			}
		}
	}()
	f(&payload)
	return ""
}

// proverSetup is a fresh verifier (head at slot 8192) with prover set ("": never
// set), and the next proof.
func proverSetup(t *testing.T, account string) any {
	t.Helper()
	anchor := [32]byte{0xa1}
	setupVerifier(t, 100, anchor)
	envAt("hive:owner", 1, slotTime(sepolia, 8192)+3600, "")
	if account == "unset on a node" {
		sdk.StateSetObject(KeyProver, "") // the node returns "" for a key never set, the test store nil
	} else if account != "" {
		if msg := callText(setProver, account); msg != "" {
			t.Fatalf("setProver(%q): %s", account, msg)
		}
	}
	return proveTip(testChain(101, 4, anchor, 0)[:2])
}

func TestProver_WhoMaySubmit(t *testing.T) {
	const refused = "only the set prover"
	for _, c := range []struct {
		name, set, caller string
		age               uint64
		want              string // "" = accepted
	}{
		{"none set: anyone, as before", "", stranger, day, ""},
		{"opened again: anyone", "anyone", stranger, day, ""},
		{"never set, as the node reads it", "unset on a node", stranger, day, ""},
		{"the prover", prover, prover, day, ""},
		{"the prover, set in lower case", strings.ToLower(prover), prover, day, ""},
		{"the prover, head exactly 7 days old", prover, prover, 7 * day, ""},
		{"a stranger", prover, stranger, day, refused},
		{"a stranger, head exactly 7 days old", prover, stranger, 7 * day, refused},
		{"the owner is not the prover", prover, "hive:owner", day, refused},
		{"part of the prover's name", prover, strings.TrimSuffix(prover, "f"), day, refused},
		{"the prover, head over 7 days old", prover, prover, 7*day + 1, "over the 168 h limit"},
	} {
		proof := proverSetup(t, c.set)
		envAt(c.caller, 1, slotTime(sepolia, 8192)+c.age, "")
		before := headState()
		msg := call(submitProof, proof)
		if (c.want == "") != (msg == "") || !strings.Contains(msg, c.want) {
			t.Errorf("%s: %q, want %q", c.name, msg, c.want)
		}
		if (headState() != before) != (c.want == "") {
			t.Errorf("%s: state %s -> %s", c.name, before, headState())
		}
	}
}

// A stranger is refused before the costly proof check; the prover's proof is
// checked like any other.
func TestProver_TheProofIsStillChecked(t *testing.T) {
	for caller, want := range map[string]string{stranger: "only the set prover", prover: "proof verification failed"} {
		proof := proverSetup(t, prover)
		sdk.SetTestSp1Verdict(false)
		envAt(caller, 1, slotTime(sepolia, 8192)+day, "")
		if msg := call(submitProof, proof); !strings.Contains(msg, want) {
			t.Errorf("%s: %q, want %q", caller, msg, want)
		}
	}
}

func TestProver_ActiveAuthorityAndDirectCallOnly(t *testing.T) {
	proof := proverSetup(t, prover)
	now := time.Unix(int64(slotTime(sepolia, 8192)+day), 0).UTC().Format("2006-01-02T15:04:05")
	for name, e := range map[string][2]string{
		"posting only":                  {prover, ""},
		"through another contract":      {"contract:other", `"` + prover + `"`},
		"a contract in its own auths":   {"contract:other", `"contract:other"`},
		"another signer's active grant": {prover, `"` + stranger + `"`},
	} {
		sdk.SetTestEnvJSON(`{"contract.id":"contract:test","msg.caller":"` + e[0] + `","msg.sender":"` + prover +
			`","msg.required_auths":[` + e[1] + `],"block.height":1,"block.timestamp":"` + now + `"}`)
		if msg := call(submitProof, proof); !strings.Contains(msg, "only the set prover") {
			t.Errorf("%s: %q, want refused", name, msg)
		}
	}
	envAt(prover, 1, slotTime(sepolia, 8192)+day, "")
	if msg := call(submitProof, proof); msg != "" {
		t.Errorf("the prover itself, signing directly: %s", msg)
	}
}

func TestProver_OnlyTheOwnerSetsAndClearsIt(t *testing.T) {
	proof := proverSetup(t, prover)
	envAt(prover, 1, slotTime(sepolia, 8192)+day, "")
	for _, p := range []string{"anyone", prover, stranger} {
		if msg := callText(setProver, p); !strings.Contains(msg, "owner required") {
			t.Fatalf("the prover set %q: %q", p, msg)
		}
	}
	envAt("hive:owner", 1, slotTime(sepolia, 8192)+day, "")
	for _, bad := range []string{"", " ", "Anyone", "anyone ", prover + " ", " " + prover, prover + "0", prover + "," + stranger, `"` + prover + `"`, "0x03363f18e1009c82b8A7797b7b806F022F00F7bf",
		"did:pkh:eip155:1:0x03363f18e1009c82b8A7797b7b806F022F00F7bg", "did:pkh:eip155:137:0x03363f18e1009c82b8A7797b7b806F022F00F7bf", "hive:magi.dao"} {
		if msg := callText(setProver, bad); !strings.Contains(msg, "prover must be") {
			t.Errorf("setProver(%q) = %q, want refused", bad, msg)
		}
	}
	// a call that lost its payload altogether
	func() {
		defer func() {
			if recover() == nil {
				t.Error("setProver(nil) went through")
			}
		}()
		setProver(nil)
	}()
	if v := sdk.StateGetObject(KeyProver); v == nil || *v != prover {
		t.Fatalf("a refused call changed the prover: %v", v)
	}
	// Replaced, then opened: each works at once.
	for _, p := range []string{stranger, "anyone"} {
		proof = proverSetup(t, prover)
		envAt("hive:owner", 1, slotTime(sepolia, 8192)+day, "")
		if msg := callText(setProver, p); msg != "" {
			t.Fatalf("setProver(%q): %s", p, msg)
		}
		envAt(stranger, 1, slotTime(sepolia, 8192)+day, "")
		if msg := call(submitProof, proof); msg != "" {
			t.Errorf("after setProver(%q) a stranger's proof: %s", p, msg)
		}
	}
}
