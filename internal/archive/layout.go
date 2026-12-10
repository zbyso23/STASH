// Package archive ties the pieces into an archive directory (SPEC §2.1):
// creation, the single writer, allocators, generation layout, and a first
// end-to-end Put/Get over plaintext DATA frames.
package archive

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strconv"

	"stash/internal/vfs"
	"stash/internal/wire"
)

// Names of the normative layout (§2.1).
const (
	RootName = "root.current"
	LockName = "writer.lock"
)

// ErrIncomplete reports an archive directory whose creation did not finish
// (generation data exists but no root.current). A STANDARD archive in this
// state was never handed to anyone; delete the directory and create again.
var ErrIncomplete = errors.New("archive creation did not complete (no root.current)")

// GenDir returns generation-XXXXXXXXXXXXXXXX (16 uppercase hex digits).
func GenDir(id uint64) string { return fmt.Sprintf("generation-%016X", id) }

// ParseGenDir parses a generation directory name in its exact form; any
// other spelling is not a generation (§2.1).
func ParseGenDir(name string) (uint64, bool) {
	const p = "generation-"
	if len(name) != len(p)+16 || name[:len(p)] != p {
		return 0, false
	}
	for _, c := range name[len(p):] {
		if !(c >= '0' && c <= '9' || c >= 'A' && c <= 'F') {
			return 0, false
		}
	}
	v, err := strconv.ParseUint(name[len(p):], 16, 64)
	return v, err == nil
}

// generations lists the generation ids present as directories.
// RetiredPrefix names a generation directory whose deletion was begun by
// renaming it (SPEC_ADDON A7.2): retired-<16 uppercase hex generation_id>.
// Such a directory is no longer part of the archive; GC removes it.
const RetiredPrefix = "retired-"

// ParseRetiredDir parses a retired-<16 hex> directory name.
func ParseRetiredDir(name string) (uint64, bool) {
	if len(name) != len(RetiredPrefix)+16 || name[:len(RetiredPrefix)] != RetiredPrefix {
		return 0, false
	}
	return ParseGenDir("generation-" + name[len(RetiredPrefix):])
}

// retiredDirs lists the retired-* directories (leftovers of an interrupted
// deletion by this or another implementation).
func retiredDirs(fsys vfs.FS) ([]uint64, error) {
	ents, err := fsys.ReadDir(".")
	if err != nil {
		return nil, err
	}
	var out []uint64
	for _, e := range ents {
		if id, ok := ParseRetiredDir(e.Name()); ok && e.IsDir() {
			out = append(out, id)
		}
	}
	return out, nil
}

func generations(fsys vfs.FS) ([]uint64, error) {
	ents, err := fsys.ReadDir(".")
	if err != nil {
		return nil, err
	}
	var out []uint64
	for _, e := range ents {
		if id, ok := ParseGenDir(e.Name()); ok && e.IsDir() {
			out = append(out, id)
		}
	}
	return out, nil
}

func readRoot(fsys vfs.FS) (wire.Root, error) {
	b, err := vfs.ReadFile(fsys, RootName, wire.RootSize+1)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			if gens, _ := generations(fsys); len(gens) > 0 {
				return wire.Root{}, ErrIncomplete
			}
		}
		return wire.Root{}, err
	}
	return wire.DecodeRoot(b)
}

// readHeader reads the Archive Header from blob 00 of a generation and
// checks it against the root (§11.1). Every blob is checked again when it
// is opened.
func readHeader(fsys vfs.FS, gen string, root wire.Root) (*wire.ArchiveHeader, error) {
	found, err := ReadHeader(fsys, gen)
	if err != nil {
		return nil, err
	}
	if found.GenerationID != root.GenerationID || found.ArchiveID != root.ArchiveID {
		return nil, fmt.Errorf("%w: blob header does not match root.current", wire.ErrCorrupt)
	}
	return found, nil
}

// ReadRoot reads and validates root.current (§2.1.1).
func ReadRoot(fsys vfs.FS) (wire.Root, error) { return readRoot(fsys) }

// Generations lists the generation ids present as directories.
func Generations(fsys vfs.FS) ([]uint64, error) { return generations(fsys) }

// ReadHeader reads the Archive Header of generation directory gen from any
// intact blob copy; copies that decode must agree (§2.2, §2.3, §11.1).
func ReadHeader(fsys vfs.FS, gen string) (*wire.ArchiveHeader, error) {
	// Every blob carries a copy (§2.2). A missing blob or one whose copy
	// does not decode is skipped here (the blob itself is then unavailable
	// or sealed); copies that decode must all agree, or the header is
	// corrupt and the archive fails closed (§2.3).
	var found *wire.ArchiveHeader
	var firstErr error
	for b := 0; b <= wire.MaxBlobOrdinal; b++ {
		f, err := fsys.OpenFile(path.Join(gen, fmt.Sprintf("frames/blob-%02X.stash", b)), 0, 0)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			if found != nil && b >= int(found.BlobCount) {
				break
			}
			continue
		}
		var hb [wire.ArchiveHeaderSize]byte
		_, err = f.ReadAt(hb[:], 0)
		f.Close()
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("blob %02X header: %w", b, err)
			}
			continue
		}
		h, err := wire.DecodeArchiveHeader(hb[:])
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if found == nil {
			found = &h
		} else if h != *found {
			return nil, fmt.Errorf("%w: header copies of blob 00..%02X disagree", wire.ErrCorrupt, b)
		}
		if b+1 >= int(found.BlobCount) {
			break
		}
	}
	if found == nil {
		return nil, firstErr
	}
	if g, ok := ParseGenDir(gen); !ok || g != found.GenerationID {
		return nil, fmt.Errorf("%w: blob header names generation %d, directory is %s", wire.ErrCorrupt, found.GenerationID, gen)
	}
	return found, nil
}
