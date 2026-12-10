package archive

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"runtime"
	"sync"

	"stash/internal/blob"
	"stash/internal/frame"
	"stash/internal/kvtab"
	"stash/internal/manifest"
	"stash/internal/parity"
	"stash/internal/wire"
)

// BlobVerify is the full-scan result of one blob.
type BlobVerify struct {
	Ordinal uint8
	Err     error // unavailable
	Frames  int
	// Damaged regions and frames found only by resynchronization
	// (§11.2.1); both mean the blob is damaged.
	Damaged    []blob.Region // the first blob.MaxRegions
	Unscanned  []blob.Region
	Candidates int
	// DamagedRegions and DamagedBytes count all damaged regions.
	DamagedRegions int
	DamagedBytes   int64
}

// GroupVerify classifies parity groups (§13.9 terms).
type GroupVerify struct {
	Total int
	// Healthy: every member validates and the stored parity equals the
	// parity recomputed from the data members.
	Healthy int
	// Degraded: members are missing or damaged, every DATA/PACKED member
	// is still reconstructable.
	Degraded int
	// Unrecoverable: a DATA/PACKED member cannot be reconstructed.
	Unrecoverable int
	// Conflicting: group fields disagree (§7); the group is unusable.
	Conflicting int
	// Inconsistent: all members validate but stored parity differs from
	// the recomputed one.
	Inconsistent int
	// Unreferenced: incomplete groups no live extent refers to (never
	// committed, e.g. a crash between the DATA and PARITY frames of a
	// group, §17.6, or dead). They protect nothing and are not damage
	// (SPEC_ADDON A7.1); compaction drops them. Counted in Total only.
	Unreferenced int
}

// VerifyReport is the result of Verify.
type VerifyReport struct {
	Blobs    []BlobVerify
	Versions int
	Bytes    int64
	// Failed lists live paths that could not be read completely (the
	// first maxFailedListed); FailedCount counts all of them.
	Failed      map[string]error
	FailedCount int
	Groups      GroupVerify
	// Repairs made while reading (hop-and-read and parity rebuilds).
	Repairs RepairStats
}

// OK reports whether nothing is damaged, missing or degraded.
func (r *VerifyReport) OK() bool {
	for _, b := range r.Blobs {
		if b.Err != nil || len(b.Damaged) > 0 || len(b.Unscanned) > 0 || b.Candidates > 0 {
			return false
		}
	}
	g := r.Groups
	return r.FailedCount == 0 && g.Degraded+g.Unrecoverable+g.Conflicting+g.Inconsistent == 0
}

// verify runs a full verification (§11): every blob scanned with
// resynchronization, every live version read completely (validating every
// frame, repairing through parity where needed), and every parity group
// checked for completeness and parity consistency.
func (v *view) verify(ctx context.Context, walk func(func(string, *manifest.Version) bool) error) (*VerifyReport, error) {
	rep := &VerifyReport{Failed: map[string]error{}, Blobs: make([]BlobVerify, v.h.BlobCount)}
	before := v.Repairs()
	var wg sync.WaitGroup
	errs := make([]error, len(v.blobs))
	for b := range v.blobs {
		rep.Blobs[b].Ordinal = uint8(b)
		bv := v.blobs[b]
		if bv == nil {
			rep.Blobs[b].Err = v.unavailable[uint8(b)]
			if rep.Blobs[b].Err == nil {
				rep.Blobs[b].Err = fmt.Errorf("blob %02X unavailable", b)
			}
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := bv.r.ResyncEach(0, func(blob.ResyncFrame) error { return nil })
			if err != nil {
				errs[b] = err
				return
			}
			bvr := &rep.Blobs[b]
			bvr.Frames, bvr.Damaged, bvr.Unscanned, bvr.Candidates = res.NFrames, res.Damaged, res.Unscanned, res.Candidates
			bvr.DamagedRegions, bvr.DamagedBytes = res.DamagedRegions, res.DamagedBytes
		}()
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			return nil, err
		}
	}
	// the live versions stream in path order to a pool of readers; nothing
	// per path is kept but the failures (the first maxFailedListed)
	type job struct {
		p   string
		ver *manifest.Version
	}
	jobs := make(chan job, 2*runtime.GOMAXPROCS(0))
	var mu sync.Mutex
	var rwg sync.WaitGroup
	for range runtime.GOMAXPROCS(0) {
		rwg.Add(1)
		go func() {
			defer rwg.Done()
			for j := range jobs {
				o := v.object(j.p, j.ver)
				n, err := io.Copy(io.Discard, o)
				o.Close()
				mu.Lock()
				rep.Versions++
				rep.Bytes += n
				if err != nil {
					if len(rep.Failed) < maxFailedListed {
						rep.Failed[j.p] = err
					}
					rep.FailedCount++
				}
				mu.Unlock()
			}
		}()
	}
	// the live (blob, frame hash) pairs, for the group classification
	// (SPEC_ADDON A7.1); a scratch table, bounded memory
	var live *kvtab.Table
	if v.h.ParityScheme != wire.ParityNone {
		live = kvtab.New(v.kv)
		defer live.Close()
	}
	var cerr error
	werr := walk(func(p string, ver *manifest.Version) bool {
		if cerr = ctx.Err(); cerr != nil {
			return false
		}
		if live != nil {
			for _, l := range ver.Loc {
				if cerr = live.Put(liveFrameKey(l.Blob, l.Hash), nil); cerr != nil {
					return false
				}
			}
		}
		jobs <- job{p, ver}
		return true
	})
	close(jobs)
	rwg.Wait()
	if werr != nil {
		return nil, werr
	}
	if cerr != nil {
		return nil, cerr
	}
	if v.h.ParityScheme != wire.ParityNone {
		// a live extent that could not be read may sit in any group that
		// lacks a data member: such groups are never called unreferenced
		unsure := rep.FailedCount > 0
		if err := v.verifyGroups(ctx, &rep.Groups, live, unsure); err != nil {
			return nil, err
		}
	}
	after := v.Repairs()
	rep.Repairs = RepairStats{Hopped: after.Hopped - before.Hopped, Rebuilt: after.Rebuilt - before.Rebuilt, Failed: after.Failed - before.Failed}
	return rep, nil
}

func liveFrameKey(b uint8, hash [32]byte) []byte {
	return append([]byte{'F', b}, hash[:]...)
}

// verifyGroups classifies every group; live, when given, holds the live
// (blob, frame hash) pairs and separates unreferenced incomplete groups.
// unsure: some live extent could not be read, so a group missing a data
// member may have held it.
func (v *view) verifyGroups(ctx context.Context, gv *GroupVerify, live *kvtab.Table, unsure bool) error {
	d := v.dir()
	d.mu.Lock()
	if err := v.refresh(d); err != nil {
		d.mu.Unlock()
		return err
	}
	d.mu.Unlock()
	return d.eachGroup(func(g uint32, ms []*hopMember) (bool, error) {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		return true, v.verifyGroup(d, g, ms, gv, live, unsure)
	})
}

// verifyGroup classifies one group. d.mu is held.
func (v *view) verifyGroup(d *frameDir, g uint32, ms []*hopMember, gv *GroupVerify, live *kvtab.Table, unsure bool) error {
	{
		gv.Total++
		if !groupUsable(ms) {
			gv.Conflicting++
			return nil
		}
		k, m, q := int(ms[0].t.GroupK), int(ms[0].t.GroupM), ms[0].quanta
		shards := make([][]byte, k+m)
		present := make([]bool, k+m)
		n := 0
		for _, mem := range ms {
			bv := v.blobs[mem.blob]
			if bv == nil {
				continue
			}
			ref, err := bv.r.ReadFrame(mem.off)
			if err != nil {
				continue
			}
			i := int(mem.t.GroupIndex)
			if ref.Trailer.BlockType == wire.BlockParity {
				shards[i] = append([]byte(nil), ref.Payload...)
			} else if shards[i], err = frame.AppendRecoveryShard(nil, ref.Bytes()); err != nil {
				ref.Release()
				continue
			}
			ref.Release()
			present[i] = true
			n++
		}
		if n < k+m {
			if live != nil {
				// held: a surviving DATA/PACKED member is live, or the
				// group rebuilt a frame a live read asked for (a live
				// member lost whole leaves no trace among ms), or a live
				// extent stayed unreadable and a data member is absent
				held, err := d.servedRead(g)
				if err != nil {
					return err
				}
				if unsure {
					known := make([]bool, k)
					for _, mem := range ms {
						if i := int(mem.t.GroupIndex); i < k && mem.t.BlockType != wire.BlockParity {
							known[i] = true
						}
					}
					for i := 0; i < k; i++ {
						held = held || !known[i]
					}
				}
				for _, mem := range ms {
					if mem.t.BlockType == wire.BlockParity {
						continue
					}
					_, ok, err := live.Get(liveFrameKey(mem.blob, mem.t.HashPayload))
					if err != nil {
						return err
					}
					held = held || ok
				}
				if !held {
					gv.Unreferenced++
					return nil
				}
			}
			dataMissing := false
			for i := 0; i < k; i++ {
				dataMissing = dataMissing || !present[i]
			}
			if dataMissing && n < k {
				gv.Unrecoverable++
			} else {
				gv.Degraded++
			}
			return nil
		}
		code, err := parity.New(v.h.ParityScheme, k, m)
		if err != nil {
			gv.Conflicting++
			return nil
		}
		want := make([][]byte, m)
		for j := range want {
			want[j] = make([]byte, wire.ParityShardLen(q))
		}
		if err := code.Encode(shards[:k], want); err != nil {
			return err
		}
		ok := true
		for j := 0; j < m; j++ {
			ok = ok && bytes.Equal(want[j], shards[k+j])
		}
		if ok {
			gv.Healthy++
		} else {
			gv.Inconsistent++
		}
	}
	return nil
}

// maxFailedListed bounds VerifyReport.Failed.
const maxFailedListed = 1000

// Verify verifies the snapshot completely (see VerifyReport).
func (r *Reader) Verify(ctx context.Context) (*VerifyReport, error) {
	return r.verify(ctx, func(fn func(string, *manifest.Version) bool) error { return r.st.Walk("", "", fn) })
}

// Verify verifies the current generation completely. Writes wait until it
// is done.
func (w *Writer) Verify(ctx context.Context) (*VerifyReport, error) {
	w.genMu.Lock() // quiesce writes: in-flight appends would look like damage
	defer w.genMu.Unlock()
	return w.verify(ctx, func(fn func(string, *manifest.Version) bool) error {
		// writes wait (genMu); the read lock keeps the state still anyway
		w.stateMu.RLock()
		defer w.stateMu.RUnlock()
		return w.journal.State().Walk("", "", fn)
	})
}
