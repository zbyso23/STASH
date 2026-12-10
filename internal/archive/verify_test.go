package archive

import (
	"context"
	"fmt"
	"testing"

	"stash/internal/vfs"
	"stash/internal/wire"
)

func TestVerify(t *testing.T) {
	ctx := context.Background()
	// clean archive with parity
	fsys := vfs.NewCrashFS()
	cfgRS := parityCfg(wire.ParityRS, 3, 2, 5, wire.ModeVariable)
	if _, err := Create(fsys, cfgRS); err != nil {
		t.Fatal(err)
	}
	want := writeObjects(t, fsys, 3)
	r, _ := OpenReader(fsys, nil)
	rep, err := r.Verify(ctx)
	r.Close()
	if err != nil || !rep.OK() || rep.Versions != len(want) || rep.Groups.Healthy != rep.Groups.Total || rep.Groups.Total == 0 {
		t.Fatalf("clean: %v %+v", err, rep)
	}
	// one damaged member per group: degraded, everything still read
	groups, _ := groupsOf(t, fsys)
	for _, ms := range groups {
		mem := ms[0]
		damage(t, fsys, blobFile(int(mem.blob)), mem.off+16, 3)
	}
	r, _ = OpenReader(fsys, nil)
	rep, err = r.Verify(ctx)
	r.Close()
	if err != nil || rep.OK() || len(rep.Failed) != 0 || rep.Groups.Degraded != len(groups) || rep.Groups.Healthy != 0 {
		t.Fatalf("damaged: %v %+v", err, rep.Groups)
	}
	damagedBlobs := 0
	for _, b := range rep.Blobs {
		if len(b.Damaged) > 0 {
			damagedBlobs++
		}
	}
	if damagedBlobs == 0 {
		t.Fatal("no damaged region reported")
	}

	// without parity damage is a failed path
	fsys = vfs.NewCrashFS()
	mustCreate(t, fsys)
	w := mustOpen(t, fsys)
	w.Put("x", data(1, 100000))
	w.Put("y", data(2, 100))
	v, _ := w.Stat("x")
	w.Close()
	rr, _ := OpenReader(fsys, nil)
	bv := rr.blobs[v.Loc[1].Blob]
	recs := bv.idx.Lookup(v.Loc[1].Hash)
	rr.Close()
	damage(t, fsys, blobFile(int(v.Loc[1].Blob)), int64(recs[0].PhysicalOffset)+16, 2)
	w = mustOpen(t, fsys)
	rep, err = w.Verify(ctx)
	w.Close()
	if err != nil || rep.OK() || rep.Failed["x"] == nil || len(rep.Failed) != 1 {
		t.Fatalf("no parity: %v %+v", err, rep)
	}
}

// An incomplete group no live extent refers to (here: the groups of a
// deleted version, one member damaged; after a crash between the DATA and
// PARITY frames of a group it is the same) protects nothing: verify counts
// it as Unreferenced, not as Degraded or Unrecoverable (SPEC_ADDON A7.1).
func TestVerifyUnreferencedGroups(t *testing.T) {
	ctx := context.Background()
	fsys := vfs.NewCrashFS()
	if _, err := Create(fsys, parityCfg(wire.ParityRS, 3, 2, 5, wire.ModeVariable)); err != nil {
		t.Fatal(err)
	}
	want := writeObjects(t, fsys, 7)
	w := mustOpen(t, fsys)
	if _, err := w.Put("dead", data(99, 150000)); err != nil {
		t.Fatal(err)
	}
	if err := w.Delete("dead"); err != nil {
		t.Fatal(err)
	}
	w.Close()
	groups, _ := groupsOf(t, fsys)
	dead := 0
	for _, ms := range groups {
		for _, mem := range ms {
			if len(mem.entries) == 1 && mem.entries[0].Path == "dead" {
				damage(t, fsys, blobFile(int(mem.blob)), mem.off+16, 3)
				dead++
				break
			}
		}
	}
	if dead == 0 {
		t.Fatal("no group of the deleted version")
	}
	r, _ := OpenReader(fsys, nil)
	rep, err := r.Verify(ctx)
	r.Close()
	g := rep.Groups
	if err != nil || rep.Versions != len(want) || len(rep.Failed) != 0 || g.Unreferenced != dead || g.Degraded+g.Unrecoverable+g.Conflicting+g.Inconsistent != 0 || g.Healthy+dead != g.Total {
		t.Fatalf("%v %+v (dead groups %d)", err, g, dead)
	}
	w = mustOpen(t, fsys)
	rep, err = w.Verify(ctx)
	w.Close()
	if err != nil || rep.Groups != g {
		t.Fatalf("writer verify: %v %+v", err, rep.Groups)
	}
}

// A live member lost whole (Prefix and tail destroyed, so no index or hop
// sees it) leaves a group whose surviving members are all PARITY. The group
// still protects live data: verify must rebuild the frame from it and count
// the group as Degraded, never as Unreferenced (SPEC_ADDON A7.1).
func TestVerifyLostLiveMember(t *testing.T) {
	ctx := context.Background()
	fsys := vfs.NewCrashFS()
	if _, err := Create(fsys, parityCfg(wire.ParityRS, 3, 2, 5, wire.ModeVariable)); err != nil {
		t.Fatal(err)
	}
	w := mustOpen(t, fsys)
	for i := 0; i < 3; i++ {
		if _, err := w.Put(fmt.Sprintf("p/%d", i), data(i, 9000)); err != nil {
			t.Fatal(err)
		}
	}
	w.Close()
	groups, _ := groupsOf(t, fsys)
	var lost *hopMember
	for _, ms := range groups {
		for _, mem := range ms {
			if mem.t.BlockType != wire.BlockParity && mem.entries[0].Path == "p/1" {
				lost = mem
			}
		}
	}
	if lost == nil {
		t.Fatal("no frame of p/1")
	}
	end := lost.off + int64(lost.quanta)*4096
	damage(t, fsys, blobFile(int(lost.blob)), lost.off, 16)
	damage(t, fsys, blobFile(int(lost.blob)), end-wire.MasterTrailerSize, wire.MasterTrailerSize)
	r, _ := OpenReader(fsys, nil)
	rep, err := r.Verify(ctx)
	r.Close()
	if err != nil {
		t.Fatal(err)
	}
	g := rep.Groups
	if g.Unreferenced != 0 || g.Degraded != 1 || rep.Repairs.Rebuilt == 0 {
		t.Fatalf("lost live member: %+v, repairs %+v", g, rep.Repairs)
	}
	// the parity of that group damaged too: the frame cannot be rebuilt,
	// the version fails and the group is Unrecoverable, not Unreferenced
	for _, mem := range groups[lost.t.GroupID] {
		if mem.t.BlockType == wire.BlockParity {
			damage(t, fsys, blobFile(int(mem.blob)), mem.off+16, 3)
		}
	}
	r, _ = OpenReader(fsys, nil)
	rep, err = r.Verify(ctx)
	r.Close()
	if err != nil {
		t.Fatal(err)
	}
	g = rep.Groups
	if g.Unreferenced != 0 || g.Unrecoverable != 1 || rep.FailedCount != 1 || rep.OK() {
		t.Fatalf("lost live member, parity damaged: %+v, failed %d", g, rep.FailedCount)
	}
}
