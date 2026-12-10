// Package fusefs mounts a STASH archive as a read-only file system
// (Linux FUSE). Objects appear as regular files, the components of their
// '/'-separated paths as directories. Reads go through a pinned reader
// snapshot (SPEC §13.1.1), so compaction never removes data an open file
// still reads; every byte is verified as usual, damaged data is repaired
// from parity or fails the read with EIO, never returned as zeros.
package fusefs

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/hanwen/go-fuse/v2/fs"
	"github.com/hanwen/go-fuse/v2/fuse"

	"stash"
)

// Options configure Mount.
type Options struct {
	// Read opens the archive (key, anchor of a HARDENED archive).
	Read stash.ReadOptions
	// AllowOther lets other users access the mount (needs
	// user_allow_other in /etc/fuse.conf for a non-root user).
	AllowOther bool
	// Debug logs every FUSE request.
	Debug bool
	// Log receives notices (shadowed paths); nil: none.
	Log func(string)
}

// Server is a mounted archive.
type Server struct {
	srv    *fuse.Server
	root   *root
	closed sync.Once
}

type root struct {
	dirNode
	archive string
	opt     Options

	mu   sync.RWMutex
	snap *snapshot // nil after unmount

	inoMu sync.Mutex
	inos  map[string]uint64 // "d:path" / "f:path" -> inode number
	next  uint64
}

// Mount opens a snapshot of the archive in dir and mounts it read-only at
// mountpoint. Call Unmount (or unmount the directory) to end it, and Wait
// to block until then.
func Mount(dir, mountpoint string, o Options) (*Server, error) {
	if o.Read.NoPin {
		return nil, fmt.Errorf("%w: a mount pins its generation (SPEC §18.2)", stash.ErrInvalid)
	}
	r, err := stash.OpenReadOnlyWith(dir, o.Read)
	if err != nil {
		return nil, err
	}
	s, err := newSnapshot(r)
	if err != nil {
		r.Close()
		return nil, err
	}
	rt := &root{archive: dir, opt: o, snap: s, inos: map[string]uint64{}, next: 2}
	rt.dirNode.root = rt
	rt.logShadowed(s)
	if o.Log != nil && len(s.lost) > 0 {
		o.Log(fmt.Sprintf("%d paths are UNRECOVERABLE (stash ls -pruned): listed, but reading them fails with EIO", len(s.lost)))
	}
	timeout := time.Hour // the snapshot never changes
	srv, err := fs.Mount(mountpoint, rt, &fs.Options{
		EntryTimeout: &timeout, AttrTimeout: &timeout, NegativeTimeout: &timeout,
		MountOptions: fuse.MountOptions{
			FsName: "stash:" + dir, Name: "stash", AllowOther: o.AllowOther, Debug: o.Debug,
			Options: []string{"ro", "nosuid", "nodev", "noexec", "default_permissions"}, DirectMount: true, MaxReadAhead: 1 << 20,
		},
	})
	if err != nil {
		s.release()
		return nil, err
	}
	return &Server{srv: srv, root: rt}, nil
}

// Unmount unmounts the file system and closes the snapshot once no file
// is open any more.
func (s *Server) Unmount() error {
	err := s.srv.Unmount()
	s.close()
	return err
}

// Wait blocks until the file system is unmounted (also from outside, by
// fusermount -u or umount).
func (s *Server) Wait() {
	s.srv.Wait()
	s.close()
}

func (s *Server) close() { s.closed.Do(s.doClose) }

func (s *Server) doClose() {
	s.root.mu.Lock()
	snap := s.root.snap
	s.root.snap = nil
	s.root.mu.Unlock()
	if snap != nil {
		snap.release()
	}
}

// Shadowed lists objects of the current snapshot hidden by a directory of
// the same name.
func (s *Server) Shadowed() []string {
	snap := s.root.current()
	if snap == nil {
		return nil
	}
	defer snap.release()
	return append([]string(nil), snap.shadowed...)
}

// ShadowedCount returns how many objects are hidden (Shadowed lists at
// most the first 1000).
func (s *Server) ShadowedCount() int {
	snap := s.root.current()
	if snap == nil {
		return 0
	}
	defer snap.release()
	return snap.nshadow
}

// Unrecoverable returns the UNRECOVERABLE paths of the current snapshot
// (listed in the tree; reading them fails with EIO, SPEC_ADDON A6.3).
func (s *Server) Unrecoverable() []string {
	snap := s.root.current()
	if snap == nil {
		return nil
	}
	defer snap.release()
	return append([]string(nil), snap.lost...)
}

// Generation returns the generation the mount pinned.
func (s *Server) Generation() uint64 {
	snap := s.root.current()
	if snap == nil {
		return 0
	}
	defer snap.release()
	return snap.r.Generation()
}

func (rt *root) logShadowed(s *snapshot) {
	if rt.opt.Log != nil && s.nshadow > 0 {
		rt.opt.Log(fmt.Sprintf("%d objects are hidden by directories of the same name (e.g. %q); read them with stash get", s.nshadow, s.shadowed[0]))
	}
}

// current returns the current snapshot with a reference, or nil after
// unmount.
func (rt *root) current() *snapshot {
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	if rt.snap == nil || !rt.snap.acquire() {
		return nil
	}
	return rt.snap
}

// ino returns the inode number of a directory or file path; distinct
// paths never share one.
func (rt *root) ino(dir bool, p string) uint64 {
	k := "f:" + p
	if dir {
		k = "d:" + p
	}
	rt.inoMu.Lock()
	defer rt.inoMu.Unlock()
	n, ok := rt.inos[k]
	if !ok {
		n = rt.next
		rt.next++
		rt.inos[k] = n
	}
	return n
}

// ---- directories

type dirNode struct {
	fs.Inode
	root *root
	path string
}

var (
	_ fs.NodeLookuper    = (*dirNode)(nil)
	_ fs.NodeReaddirer   = (*dirNode)(nil)
	_ fs.NodeGetattrer   = (*dirNode)(nil)
	_ fs.NodeStatfser    = (*dirNode)(nil)
	_ fs.NodeGetattrer   = (*fileNode)(nil)
	_ fs.NodeOpener      = (*fileNode)(nil)
	_ fs.NodeGetxattrer  = (*fileNode)(nil)
	_ fs.NodeListxattrer = (*fileNode)(nil)
	_ fs.FileReader      = (*handle)(nil)
	_ fs.FileReleaser    = (*handle)(nil)
)

func (d *dirNode) Getattr(ctx context.Context, _ fs.FileHandle, out *fuse.AttrOut) syscall.Errno {
	s := d.root.current()
	if s == nil {
		return syscall.ENOENT
	}
	defer s.release()
	if ok, err := s.isDir(d.path); err != nil || !ok {
		return dirErr(err)
	}
	dirAttr(&out.Attr, s, d.root.ino(true, d.path), 0)
	return 0
}

// dirErr maps a failed directory query: a state read error is EIO.
func dirErr(err error) syscall.Errno {
	if err != nil {
		return syscall.EIO
	}
	return syscall.ENOENT
}

func dirAttr(a *fuse.Attr, s *snapshot, ino uint64, n int) {
	a.Ino = ino
	a.Mode = fuse.S_IFDIR | 0o555
	a.Nlink = 2
	a.Size = uint64(n)
	setTimes(a, s)
}

func fileAttr(a *fuse.Attr, s *snapshot, ino uint64, in stash.Info) {
	a.Ino = ino
	a.Mode = fuse.S_IFREG | 0o444
	a.Nlink = 1
	a.Size = uint64(in.Size)
	a.Blocks = (a.Size + 511) / 512
	a.Blksize = 1 << 16
	setTimes(a, s)
}

// setTimes: objects carry no timestamps (SPEC §9); every entry shows the
// time its snapshot was opened.
func setTimes(a *fuse.Attr, s *snapshot) {
	t := s.at
	a.SetTimes(&t, &t, &t)
}

func (d *dirNode) Lookup(ctx context.Context, name string, out *fuse.EntryOut) (*fs.Inode, syscall.Errno) {
	s := d.root.current()
	if s == nil {
		return nil, syscall.ENOENT
	}
	defer s.release()
	if strings.Contains(name, "/") {
		return nil, syscall.ENOENT
	}
	p := join(d.path, name)
	isDir, err := s.isDir(p)
	if err != nil {
		return nil, syscall.EIO
	}
	if isDir {
		ino := d.root.ino(true, p)
		dirAttr(&out.Attr, s, ino, 0)
		return d.NewInode(ctx, &dirNode{root: d.root, path: p}, fs.StableAttr{Mode: fuse.S_IFDIR, Ino: ino}), 0
	}
	in, ok, err := s.file(p)
	if err != nil || !ok {
		return nil, dirErr(err)
	}
	ino := d.root.ino(false, p)
	fileAttr(&out.Attr, s, ino, in)
	return d.NewInode(ctx, &fileNode{root: d.root, path: p}, fs.StableAttr{Mode: fuse.S_IFREG, Ino: ino}), 0
}

func (d *dirNode) Readdir(ctx context.Context) (fs.DirStream, syscall.Errno) {
	s := d.root.current()
	if s == nil {
		return nil, syscall.ENOENT
	}
	defer s.release()
	if ok, err := s.isDir(d.path); err != nil || !ok {
		return nil, dirErr(err)
	}
	kids, err := s.children(d.path)
	if err != nil {
		return nil, syscall.EIO
	}
	out := make([]fuse.DirEntry, 0, len(kids))
	for _, c := range kids {
		mode := uint32(fuse.S_IFREG)
		if c.isDir {
			mode = fuse.S_IFDIR
		}
		out = append(out, fuse.DirEntry{Name: c.name, Mode: mode, Ino: d.root.ino(c.isDir, join(d.path, c.name))})
	}
	return fs.NewListDirStream(out), 0
}

func (d *dirNode) Statfs(ctx context.Context, out *fuse.StatfsOut) syscall.Errno {
	s := d.root.current()
	if s == nil {
		return syscall.ENOENT
	}
	defer s.release()
	out.Bsize = 4096
	out.Frsize = 4096
	out.Blocks = uint64(s.bytes+4095) / 4096
	out.Files = uint64(s.files)
	out.NameLen = 255
	return 0
}

// ---- files

type fileNode struct {
	fs.Inode
	root *root
	path string
}

func (f *fileNode) Getattr(ctx context.Context, fh fs.FileHandle, out *fuse.AttrOut) syscall.Errno {
	if h, ok := fh.(*handle); ok { // the version this handle reads
		fileAttr(&out.Attr, h.snap, f.root.ino(false, f.path), h.info)
		return 0
	}
	s := f.root.current()
	if s == nil {
		return syscall.ENOENT
	}
	defer s.release()
	in, ok, err := s.file(f.path)
	if err != nil || !ok {
		return dirErr(err)
	}
	fileAttr(&out.Attr, s, f.root.ino(false, f.path), in)
	return 0
}

// handle is an open file: one object version of one snapshot.
type handle struct {
	snap *snapshot
	info stash.Info
	obj  *stash.Object
}

func (f *fileNode) Open(ctx context.Context, flags uint32) (fs.FileHandle, uint32, syscall.Errno) {
	if flags&(syscall.O_WRONLY|syscall.O_RDWR|syscall.O_TRUNC|syscall.O_APPEND) != 0 {
		return nil, 0, syscall.EROFS
	}
	s := f.root.current()
	if s == nil {
		return nil, 0, syscall.ENOENT
	}
	in, ok, err := s.file(f.path)
	if err != nil || !ok {
		s.release()
		return nil, 0, dirErr(err)
	}
	o, err := s.r.OpenObject(f.path)
	if err != nil {
		s.release()
		return nil, 0, errno(err)
	}
	// versions are immutable (SPEC §9.5) and the snapshot fixed
	return &handle{snap: s, info: in, obj: o}, fuse.FOPEN_KEEP_CACHE, 0
}

func (h *handle) Read(ctx context.Context, dest []byte, off int64) (fuse.ReadResult, syscall.Errno) {
	if off >= h.info.Size {
		return fuse.ReadResultData(nil), 0
	}
	n, err := h.obj.ReadAt(dest, off)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, errno(err)
	}
	return fuse.ReadResultData(dest[:n]), 0
}

func (h *handle) Release(ctx context.Context) syscall.Errno {
	h.obj.Close()
	h.snap.release()
	return 0
}

// errno maps archive errors: damaged or missing committed data is EIO, and
// so is an UNRECOVERABLE path (ErrUnrecoverable is not ErrNotFound).
func errno(err error) syscall.Errno {
	switch {
	case errors.Is(err, stash.ErrNotFound):
		return syscall.ENOENT
	default:
		return syscall.EIO
	}
}

// Extended attributes: user.stash.version is the object's file_ver,
// user.stash.extents its number of extents.
var xattrs = []string{"user.stash.version", "user.stash.extents"}

func (f *fileNode) Getxattr(ctx context.Context, attr string, dest []byte) (uint32, syscall.Errno) {
	s := f.root.current()
	if s == nil {
		return 0, syscall.ENOENT
	}
	defer s.release()
	in, ok, err := s.file(f.path)
	if err != nil || !ok {
		return 0, dirErr(err)
	}
	var v string
	switch attr {
	case xattrs[0]:
		v = strconv.FormatUint(in.FileVer, 10)
	case xattrs[1]:
		v = strconv.Itoa(in.Extents)
	default:
		return 0, syscall.ENODATA
	}
	if len(dest) < len(v) {
		return uint32(len(v)), syscall.ERANGE
	}
	return uint32(copy(dest, v)), 0
}

func (f *fileNode) Listxattr(ctx context.Context, dest []byte) (uint32, syscall.Errno) {
	var b []byte
	for _, x := range xattrs {
		b = append(append(b, x...), 0)
	}
	if len(dest) < len(b) {
		return uint32(len(b)), syscall.ERANGE
	}
	return uint32(copy(dest, b)), 0
}
