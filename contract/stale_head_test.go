package main

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"zk-header-verifier/sdk"
)

// STALE-HEAD-1: a proof may start only from a beacon head at most 7 days old by
// Hive block time (Across SP1Helios MAX_SLOT_AGE); past that only the owner's
// timelocked rebootstrap restarts proofs.

const (
	sepolia = uint64(11155111)
	day     = uint64(24 * 3600)
)

// envAt makes caller the signer (active authority) at Hive height h and Hive
// time unix; ts overrides the time's text when not empty.
func envAt(caller string, h, unix uint64, ts string) {
	if ts == "" {
		ts = time.Unix(int64(unix), 0).UTC().Format("2006-01-02T15:04:05")
	}
	sdk.SetTestEnvJSON(`{"contract.id":"contract:test","msg.caller":"` + caller + `","msg.sender":"` + caller +
		`","msg.required_auths":["` + caller + `"],"block.height":` + strconv.FormatUint(h, 10) +
		`,"block.timestamp":"` + ts + `"}`)
}

func headState() string {
	get := func(k string) string {
		if v := sdk.StateGetObject(k); v != nil {
			return *v
		}
		return "-"
	}
	return "bh=" + get(KeyBeaconHead) + " h=" + get(KeyLastHeight)
}

func TestStaleHead_ProofFromAHeadOverSevenDaysOldIsRefused(t *testing.T) {
	anchor := [32]byte{0xa1}
	setupVerifier(t, 100, anchor)
	chain := testChain(101, 4, anchor, 0)
	t0 := slotTime(sepolia, 8192)

	envAt("hive:owner", 1, t0+7*day+1, "")
	before := headState()
	if msg := call(submitProof, proveTip(chain[:2])); !strings.Contains(msg, "h old, over the 168 h limit") {
		t.Fatalf("a proof from a head 7 days and 1 s old = %q, want refused", msg)
	}
	// Checked before the costly verify: a proof that would fail it gets the age refusal.
	sdk.SetTestSp1Verdict(false)
	if msg := call(submitProof, proveTip(chain[:2])); !strings.Contains(msg, "over the 168 h limit") {
		t.Fatalf("a bad proof from a stale head = %q, want the age refusal first", msg)
	}
	sdk.SetTestSp1Verdict(true)
	if after := headState(); after != before {
		t.Fatalf("a refused proof changed state: %s -> %s", before, after)
	}

	envAt("hive:owner", 1, t0+7*day, "")
	if msg := call(submitProof, proveTip(chain[:2])); msg != "" {
		t.Fatalf("a proof from a head exactly 7 days old: %s", msg)
	}
	if getBeaconHead() != 8192+32 {
		t.Fatalf("bh = %d, want 8224", getBeaconHead())
	}
}

func TestStaleHead_HiveTimeBehindTheHeadOrUnreadable(t *testing.T) {
	anchor := [32]byte{0xa1}
	setupVerifier(t, 100, anchor)
	chain := testChain(101, 4, anchor, 0)
	for _, ts := range []string{"", "not a time", "2022-06-21 17:18:24"} {
		sdk.SetTestTimestamp(ts)
		if msg := call(submitProof, proveTip(chain[:2])); !strings.Contains(msg, "block time unreadable") {
			t.Fatalf("block.timestamp %q: %q, want refused", ts, msg)
		}
	}
	// A new head whose slot is still to come is refused: it would block every
	// later proof and never look stale. RFC 3339 is the node's other layout.
	at := func(unix uint64) { sdk.SetTestTimestamp(time.Unix(int64(unix), 0).UTC().Format(time.RFC3339)) }
	at(slotTime(sepolia, 8192+32) - 1)
	if msg := call(submitProof, proveTip(chain[:2])); !strings.Contains(msg, "does not exist yet") {
		t.Fatalf("a new head one second ahead of the Hive time = %q, want refused", msg)
	}
	at(slotTime(sepolia, 8192+32))
	if msg := call(submitProof, proveTip(chain[:2])); msg != "" {
		t.Fatalf("a new head at the Hive time: %s", msg)
	}
}

func TestStaleHead_MainnetHeadAndTestChains(t *testing.T) {
	// The live mainnet verifier on 12-08: bh 15812864, 49 h old.
	const live = uint64(15812864)
	// Genesis times pinned apart from the map: the beacon API's genesis_time
	// (/eth/v1/beacon/genesis, 12-08: mainnet 1606824023, Sepolia 1655733600)
	// gives these start times for the live heads (mainnet bh 15812864, testnet
	// bh 11730976, read 12-08).
	for cid, want := range map[uint64]time.Time{
		1:       time.Date(2026, 12, 6, 17, 33, 11, 0, time.UTC),
		sepolia: time.Date(2026, 12, 5, 21, 15, 12, 0, time.UTC),
	} {
		slot := map[uint64]uint64{1: live, sepolia: 11730976}[cid]
		if got := slotTime(cid, slot); got != uint64(want.Unix()) {
			t.Fatalf("chain %d slot %d starts %s, want %s", cid, slot, time.Unix(int64(got), 0).UTC(), want)
		}
	}
	anchor := [32]byte{0xa1}
	chain := testChain(101, 4, anchor, 0)
	mainnet := func() {
		setupVerifier(t, 100, anchor)
		sdk.StateSetObject(KeyExpectedChainId, "1")
		sdk.StateSetObject(KeyBeaconHead, strconv.FormatUint(live, 10))
		sdk.StateSetObject(SyncCommitteePrefix+strconv.FormatUint(syncPeriod(live), 10), strings.Repeat("22", 32))
	}
	mainnet()
	setHiveTime(slotTime(1, live) + 7*day + 1)
	if msg := call(submitProof, proveTip(chain[:2])); !strings.Contains(msg, "over the 168 h limit") {
		t.Fatalf("mainnet head 7 days and 1 s old = %q, want refused", msg)
	}
	mainnet()
	setHiveTime(slotTime(1, live) + 49*3600)
	if msg := call(submitProof, proveTip(chain[:2])); msg != "" {
		t.Fatalf("mainnet head 49 h old (12-08): %s", msg)
	}
	// A test deployment's chain has no beacon genesis time here: no bound.
	setupVerifier(t, 100, anchor)
	sdk.StateSetObject(KeyExpectedChainId, "31337")
	setHiveTime(slotTime(sepolia, 8192) + 365*day)
	if msg := call(submitProof, proveTip(chain[:2])); msg != "" {
		t.Fatalf("a test chain's head a year old: %s", msg)
	}
}

// rebootstrapTo is a rebootstrap payload for a checkpoint whose committee is the
// one testPublicValues proves from (0x22...).
func rebootstrapTo(head uint64) string {
	return `{"head":` + strconv.FormatUint(head, 10) + `,"sync_committee_hash":"0x` + strings.Repeat("22", 32) + `"}`
}

func TestStaleHead_RebootstrapRestartsAStaleVerifier(t *testing.T) {
	anchor := [32]byte{0xa1}
	setupVerifier(t, 100, anchor)
	chain := testChain(101, 6, anchor, 0)
	t0 := slotTime(sepolia, 8192)
	const checkpoint = uint64(3 * 8192) // period 3

	envAt("hive:owner", 1000, t0+7*day, "")
	if msg := call(propose, map[string]string{"action": "rebootstrap", "payload": rebootstrapTo(checkpoint)}); msg != "" {
		t.Fatalf("propose rebootstrap: %s", msg)
	}
	id := uint64(1)
	envAt("hive:owner", 1000+RebootstrapTimelock-1, t0+9*day, "")
	if msg := call(execute, byID(id)); !strings.Contains(msg, "timelock not elapsed") {
		t.Fatalf("execute before the timelock = %q", msg)
	}
	executed := t0 + 9*day
	envAt("hive:owner", 1000+RebootstrapTimelock, executed, "")
	if msg := call(execute, byID(id)); msg != "" {
		t.Fatalf("execute rebootstrap on a stale head: %s", msg)
	}
	if got, want := headState(), "bh="+strconv.FormatUint(checkpoint, 10)+" h=100"; got != want {
		t.Fatalf("after rebootstrap %s, want %s", got, want)
	}
	if sc := sdk.StateGetObject(SyncCommitteePrefix + "3"); sc == nil || *sc != strings.Repeat("22", 32) {
		t.Fatalf("sc-3 = %v", sc)
	}

	// Its age counts from its own slot, as every head's: no grace period, in which
	// a committee long off duty could sign.
	limit := slotTime(sepolia, checkpoint) + 7*day
	envAt("hive:anyone", 1000+RebootstrapTimelock+1, limit+1, "")
	if msg := call(submitProof, proveTip(chain[:2])); !strings.Contains(msg, "over the 168 h limit") {
		t.Fatalf("the first proof from a checkpoint 7 days and 1 s old = %q, want refused", msg)
	}
	envAt("hive:anyone", 1000+RebootstrapTimelock+1, limit, "")
	if msg := call(submitProof, proveTip(chain[:2])); msg != "" {
		t.Fatalf("the first proof from a checkpoint 7 days old: %s", msg)
	}
}

func TestStaleHead_RebootstrapRefusals(t *testing.T) {
	anchor := [32]byte{0xa1}
	t0 := slotTime(sepolia, 8192)
	setupVerifier(t, 100, anchor)

	envAt("hive:mallory", 1000, t0+7*day, "")
	if msg := call(propose, map[string]string{"action": "rebootstrap", "payload": rebootstrapTo(3 * 8192)}); msg == "" {
		t.Fatal("a non-owner proposed a rebootstrap")
	}
	envAt("hive:owner", 1000, t0+7*day, "")
	for payload, want := range map[string]string{
		rebootstrapTo(8192):                           "past the stored beacon head",
		rebootstrapTo(100):                            "past the stored beacon head",
		`{"head":24576,"sync_committee_hash":"0x22"}`: "32-byte hex",
		`{"head":24576,"sync_committee_hash":"0x` + NoNextSyncCommittee + `"}`: "no-committee sentinel",
		`{"head":"x","sync_committee_hash":1}`:                                 "invalid payload JSON",
		`{"head":24576,"head":24608,"sync_committee_hash":"0x22"}`:             "exactly once",
	} {
		if msg := call(propose, map[string]string{"action": "rebootstrap", "payload": payload}); !strings.Contains(msg, want) {
			t.Fatalf("propose rebootstrap %s = %q, want %q", payload, msg, want)
		}
	}

	// A head proofs still continue from is never replaced, on a public chain or a test one.
	for _, cid := range []string{"11155111", "31337"} {
		setupVerifier(t, 100, anchor)
		sdk.StateSetObject(KeyExpectedChainId, cid)
		envAt("hive:owner", 1000, t0+3*day, "") // the checkpoint's slot time is t0 + 2.3 d
		if msg := call(propose, map[string]string{"action": "rebootstrap", "payload": rebootstrapTo(3 * 8192)}); msg != "" {
			t.Fatalf("propose: %s", msg)
		}
		before := headState()
		envAt("hive:owner", 1000+RebootstrapTimelock, t0+7*day, "")
		if msg := call(execute, byID(1)); !strings.Contains(msg, "not stale") {
			t.Fatalf("chain %s: execute on a head 7 days old = %q, want refused", cid, msg)
		}
		if after := headState(); after != before {
			t.Fatalf("a refused rebootstrap changed state: %s -> %s", before, after)
		}
	}

	// A period whose committee is already trusted keeps it.
	setupVerifier(t, 100, anchor)
	envAt("hive:owner", 1000, t0+7*day, "")
	if msg := call(propose, map[string]string{"action": "rebootstrap", "payload": rebootstrapTo(3 * 8192)}); msg != "" {
		t.Fatalf("propose: %s", msg)
	}
	sdk.StateSetObject(SyncCommitteePrefix+"3", strings.Repeat("33", 32))
	envAt("hive:owner", 1000+RebootstrapTimelock, t0+9*day, "")
	if msg := call(execute, byID(1)); !strings.Contains(msg, "different sync committee is already trusted") {
		t.Fatalf("execute over a trusted committee = %q, want refused", msg)
	}
	if getBeaconHead() != 8192 {
		t.Fatalf("bh moved to %d", getBeaconHead())
	}
}

// R1-FUTURE-CHECKPOINT (clauderfly-ff 12-08): a head whose slot time is still
// ahead of the Hive time is refused at propose (and again at execute); before,
// a mistyped slot executed, read 0 days old until that time, and every later
// rebootstrap was refused as "not stale".
func TestStaleHead_RebootstrapToAFutureSlotIsRefused(t *testing.T) {
	anchor := [32]byte{0xa1}
	t0 := slotTime(sepolia, 8192)
	const checkpoint = uint64(3 * 8192)
	now := slotTime(sepolia, checkpoint)
	cases := []struct {
		name    string
		head    uint64
		unix    uint64
		ts      string
		refused string
	}{
		{"typo, ~9 years ahead", checkpoint * 1000, t0 + 8*day, "", "does not exist yet"},
		{"far beyond uint64 slot time", ^uint64(0), t0 + 8*day, "", "does not exist yet"},
		{"one slot ahead", checkpoint + 1, now, "", "does not exist yet"},
		{"slot time = Hive time", checkpoint, now, "", ""},
		{"Hive time before the beacon genesis", checkpoint, 1655733600 - 1, "", "does not exist yet"},
		{"unreadable Hive time", checkpoint, 0, "12/08/2026", "block time unreadable"},
	}
	for _, c := range cases {
		setupVerifier(t, 100, anchor)
		envAt("hive:owner", 1000, c.unix, c.ts)
		msg := call(propose, map[string]string{"action": "rebootstrap", "payload": rebootstrapTo(c.head)})
		if (c.refused == "" && msg != "") || !strings.Contains(msg, c.refused) {
			t.Fatalf("%s: propose = %q, want %q", c.name, msg, c.refused)
		}
	}

	// ff's PoC: the typo is refused, so the owner proposes the right slot and the
	// verifier restarts; a test chain (no genesis time) keeps no time bound.
	setupVerifier(t, 100, anchor)
	envAt("hive:owner", 1000, t0+7*day, "")
	if msg := call(propose, map[string]string{"action": "rebootstrap", "payload": rebootstrapTo(checkpoint * 1000)}); !strings.Contains(msg, "does not exist yet") {
		t.Fatalf("typo propose = %q", msg)
	}
	if msg := call(propose, map[string]string{"action": "rebootstrap", "payload": rebootstrapTo(checkpoint)}); msg != "" {
		t.Fatalf("propose: %s", msg)
	}
	envAt("hive:owner", 1000+RebootstrapTimelock, t0+9*day, "")
	if msg := call(execute, byID(1)); msg != "" {
		t.Fatalf("execute: %s", msg)
	}
	setupVerifier(t, 100, anchor)
	sdk.StateSetObject(KeyExpectedChainId, "31337")
	envAt("hive:owner", 1000, t0+7*day, "")
	if msg := call(propose, map[string]string{"action": "rebootstrap", "payload": rebootstrapTo(checkpoint * 1000)}); msg != "" {
		t.Fatalf("test chain propose: %s", msg)
	}
}

// A checkpoint no proof could start from once the restart is in force would cost another 48 hours.
func TestStaleHead_RebootstrapToAnOldCheckpointIsRefused(t *testing.T) {
	const checkpoint = uint64(3 * 8192)
	at := slotTime(sepolia, checkpoint)
	ask := map[string]string{"action": "rebootstrap", "payload": rebootstrapTo(checkpoint)}
	setupVerifier(t, 100, [32]byte{0xa1})
	envAt("hive:owner", 1000, at+5*day+1, "")
	if msg := call(propose, ask); !strings.Contains(msg, "newer checkpoint") {
		t.Fatalf("5 days and 1 s old at propose = %q, want refused", msg)
	}
	envAt("hive:owner", 1000, at+5*day, "")
	if msg := call(propose, ask); msg != "" {
		t.Fatalf("5 days old at propose: %s", msg)
	}
	envAt("hive:owner", 1000+RebootstrapTimelock, at+7*day+1, "")
	if msg := call(execute, byID(1)); !strings.Contains(msg, "newer checkpoint") || getBeaconHead() != 8192 {
		t.Fatalf("7 days and 1 s old at execute = %q, head %d", msg, getBeaconHead())
	}
	envAt("hive:owner", 1000+RebootstrapTimelock, at+7*day, "")
	if msg := call(execute, byID(1)); msg != "" || getBeaconHead() != checkpoint {
		t.Fatalf("7 days old at execute: %q, head %d", msg, getBeaconHead())
	}
}
