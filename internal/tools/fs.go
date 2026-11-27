package tools

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/ohno1007/wifi_mcp/internal/mcp"
)

// protected paths fs_delete refuses to remove (a seatbelt against a model
// typo bricking the phone; shell_exec is deliberately unrestricted).
var protected = map[string]bool{
	"/": true, "/system": true, "/vendor": true, "/product": true, "/odm": true, "/apex": true,
	"/data": true, "/data/data": true, "/data/app": true, "/data/system": true, "/data/local": true,
	"/proc": true, "/sys": true, "/dev": true, "/etc": true, "/bin": true, "/sbin": true,
	"/usr": true, "/lib": true, "/boot": true, "/storage": true, "/mnt": true, "/sdcard": true,
}

func cleanPath(p string) (string, error) {
	if strings.TrimSpace(p) == "" {
		return "", errors.New("path is empty")
	}
	if !filepath.IsAbs(p) {
		wd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		p = filepath.Join(wd, p)
	}
	return filepath.Clean(p), nil
}

func modeString(fi fs.FileInfo) string { return fi.Mode().String() }

func ownerOf(fi fs.FileInfo) (uid, gid uint32) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return st.Uid, st.Gid
	}
	return 0, 0
}

func fileKind(fi fs.FileInfo) string {
	switch m := fi.Mode(); {
	case m.IsDir():
		return "dir"
	case m&fs.ModeSymlink != 0:
		return "symlink"
	case m.IsRegular():
		return "file"
	default:
		return "special"
	}
}

func listLine(p string, fi fs.FileInfo, name string) string {
	uid, gid := ownerOf(fi)
	line := fmt.Sprintf("%s %d:%d %d %s %s", modeString(fi), uid, gid, fi.Size(), fi.ModTime().Format("2006-01-02 15:04:05"), name)
	if fi.Mode()&fs.ModeSymlink != 0 {
		if t, err := os.Readlink(p); err == nil {
			line += " -> " + t
		}
	}
	return line
}

func selinuxContext(p string) string {
	buf := make([]byte, 256)
	n, err := syscall.Getxattr(p, "security.selinux", buf)
	if err != nil || n <= 0 {
		return ""
	}
	return strings.TrimRight(string(buf[:n]), "\x00")
}

func (e *Env) fsTools() []*mcp.Tool {
	type listArgs struct {
		Path       string `json:"path"`
		Recursive  bool   `json:"recursive"`
		MaxDepth   int    `json:"max_depth"`
		MaxEntries int    `json:"max_entries"`
	}
	list := mcp.New("fs_list",
		"List a directory (ls -l style: mode uid:gid size mtime name). With recursive=true walks subdirectories up to max_depth.",
		mcp.Obj(map[string]any{
			"path":        mcp.Str("Directory (or file) path"),
			"recursive":   mcp.Bool("Descend into subdirectories"),
			"max_depth":   mcp.Int("Recursion depth when recursive (default 3)"),
			"max_entries": mcp.Int("Stop after this many entries (default 500, max 5000)"),
		}, "path"),
		func(ctx context.Context, a listArgs) (*mcp.Result, error) {
			root, err := cleanPath(a.Path)
			if err != nil {
				return nil, err
			}
			limit := clamp(a.MaxEntries, 500, 1, 5000)
			depth := 1
			if a.Recursive {
				depth = clamp(a.MaxDepth, 3, 1, 32)
			}
			rfi, err := os.Lstat(root)
			if err != nil {
				return nil, err
			}
			if !rfi.IsDir() {
				return mcp.Text(listLine(root, rfi, root)), nil
			}
			var b strings.Builder
			n := 0
			var walk func(dir string, d int) bool
			walk = func(dir string, d int) bool {
				ents, err := os.ReadDir(dir)
				if err != nil {
					fmt.Fprintf(&b, "# %s: %v\n", dir, err)
				}
				sort.Slice(ents, func(i, j int) bool { return ents[i].Name() < ents[j].Name() })
				for _, de := range ents {
					if ctx.Err() != nil {
						return false
					}
					if n >= limit {
						fmt.Fprintf(&b, "# truncated at %d entries\n", limit)
						return false
					}
					full := filepath.Join(dir, de.Name())
					fi, err := de.Info()
					if err != nil {
						fmt.Fprintf(&b, "? %s (%v)\n", full, err)
						continue
					}
					rel, _ := filepath.Rel(root, full)
					b.WriteString(listLine(full, fi, rel) + "\n")
					n++
					if fi.IsDir() && d < depth {
						if !walk(full, d+1) {
							return false
						}
					}
				}
				return true
			}
			walk(root, 1)
			if n == 0 {
				b.WriteString("(empty)\n")
			}
			return mcp.Text(b.String()), nil
		}).RO()

	type pathArgs struct {
		Path   string `json:"path"`
		SHA256 bool   `json:"sha256"`
	}
	stat := mcp.New("fs_stat", "Stat a path: type, size, mode, owner, times, symlink target and SELinux context.",
		mcp.Obj(map[string]any{
			"path":   mcp.Str("Path"),
			"sha256": mcp.Bool("Also compute the SHA-256 of a regular file (to verify a push)"),
		}, "path"),
		func(ctx context.Context, a pathArgs) (*mcp.Result, error) {
			p, err := cleanPath(a.Path)
			if err != nil {
				return nil, err
			}
			fi, err := os.Lstat(p)
			if err != nil {
				return nil, err
			}
			uid, gid := ownerOf(fi)
			var b strings.Builder
			fmt.Fprintf(&b, "path: %s\ntype: %s\nsize: %d (%s)\nmode: %s (%04o)\nowner: %d:%d\nmtime: %s\n",
				p, fileKind(fi), fi.Size(), human(fi.Size()), fi.Mode(), fi.Mode().Perm(), uid, gid, fi.ModTime().Format(time.RFC3339))
			if st, ok := fi.Sys().(*syscall.Stat_t); ok {
				fmt.Fprintf(&b, "inode: %d\nnlink: %d\natime: %s\nctime: %s\n", st.Ino, st.Nlink,
					time.Unix(int64(st.Atim.Sec), int64(st.Atim.Nsec)).Format(time.RFC3339),
					time.Unix(int64(st.Ctim.Sec), int64(st.Ctim.Nsec)).Format(time.RFC3339))
			}
			if fi.Mode()&fs.ModeSymlink != 0 {
				if t, err := os.Readlink(p); err == nil {
					fmt.Fprintf(&b, "target: %s\n", t)
				}
			}
			if c := selinuxContext(p); c != "" {
				fmt.Fprintf(&b, "selinux: %s\n", c)
			}
			if a.SHA256 && fi.Mode().IsRegular() {
				f, err := os.Open(p)
				if err != nil {
					return nil, err
				}
				defer f.Close()
				h := sha256.New()
				if _, err := io.Copy(h, f); err != nil {
					return nil, err
				}
				fmt.Fprintf(&b, "sha256: %x\n", h.Sum(nil))
			}
			return mcp.Text(b.String()), nil
		}).RO()

	type readArgs struct {
		Path     string `json:"path"`
		Offset   int64  `json:"offset"`
		Length   int    `json:"length"`
		Encoding string `json:"encoding"`
	}
	read := mcp.New("fs_read",
		"Read a file (works on /proc and /sys too). Text is returned as-is; binary data automatically as base64. "+
			"Negative offset reads from the end (tail). Use offset/length to page through big files.",
		mcp.Obj(map[string]any{
			"path":     mcp.Str("File path"),
			"offset":   mcp.Int("Byte offset (negative = from end)"),
			"length":   mcp.Int("Bytes to read (default = max output, hard max 4 MiB)"),
			"encoding": mcp.Enum("Output encoding (default auto)", "auto", "utf8", "base64"),
		}, "path"),
		func(ctx context.Context, a readArgs) (*mcp.Result, error) {
			p, err := cleanPath(a.Path)
			if err != nil {
				return nil, err
			}
			f, err := os.Open(p)
			if err != nil {
				return nil, err
			}
			defer f.Close()
			fi, err := f.Stat()
			if err != nil {
				return nil, err
			}
			if fi.IsDir() {
				return nil, fmt.Errorf("%s is a directory (use fs_list)", p)
			}
			limit := clamp(a.Length, e.cfg.MaxOutput, 1, 4<<20)
			off := a.Offset
			if off < 0 {
				off = max(fi.Size()+off, 0)
			}
			if off > 0 {
				if _, err := f.Seek(off, io.SeekStart); err != nil {
					return nil, err
				}
			}
			data, err := io.ReadAll(io.LimitReader(f, int64(limit)))
			if err != nil && len(data) == 0 {
				return nil, err
			}
			eof := len(data) < limit
			enc := a.Encoding
			if enc == "" || enc == "auto" {
				enc = "utf8"
				t := data
				for i := 0; i < 3 && len(t) > 0 && !utf8.Valid(t); i++ { // tolerate a rune cut at the end
					t = t[:len(t)-1]
				}
				if !utf8.Valid(t) {
					enc = "base64"
				}
			}
			hdr := fmt.Sprintf("[fs_read %s size=%d offset=%d read=%d encoding=%s eof=%t]\n", p, fi.Size(), off, len(data), enc, eof)
			if enc == "base64" {
				return mcp.Text(hdr + base64.StdEncoding.EncodeToString(data)), nil
			}
			return mcp.Text(hdr + strings.ToValidUTF8(string(data), "�")), nil
		}).RO()

	type writeArgs struct {
		Path     string `json:"path"`
		Content  string `json:"content"`
		Encoding string `json:"encoding"`
		Append   bool   `json:"append"`
		Mode     string `json:"mode"`
		Mkdirs   bool   `json:"mkdirs"`
	}
	write := mcp.New("fs_write", "Create/overwrite (or append to) a file.",
		mcp.Obj(map[string]any{
			"path":     mcp.Str("File path"),
			"content":  mcp.Str("File content"),
			"encoding": mcp.Enum("How content is encoded (default utf8)", "utf8", "base64"),
			"append":   mcp.Bool("Append instead of truncating"),
			"mode":     mcp.Str("Octal permission bits for a new file, e.g. 0644 (default 0644)"),
			"mkdirs":   mcp.Bool("Create missing parent directories"),
		}, "path", "content"),
		func(ctx context.Context, a writeArgs) (*mcp.Result, error) {
			p, err := cleanPath(a.Path)
			if err != nil {
				return nil, err
			}
			data := []byte(a.Content)
			if a.Encoding == "base64" {
				if data, err = base64.StdEncoding.DecodeString(a.Content); err != nil {
					return nil, fmt.Errorf("bad base64: %w", err)
				}
			}
			perm := fs.FileMode(0o644)
			if a.Mode != "" {
				v, err := strconv.ParseUint(a.Mode, 8, 32)
				if err != nil {
					return nil, fmt.Errorf("bad mode %q (want octal like 0644)", a.Mode)
				}
				perm = fs.FileMode(v) & 0o7777
			}
			if a.Mkdirs {
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					return nil, err
				}
			}
			flags := os.O_WRONLY | os.O_CREATE | os.O_TRUNC
			if a.Append {
				flags = os.O_WRONLY | os.O_CREATE | os.O_APPEND
			}
			f, err := os.OpenFile(p, flags, perm)
			if err != nil {
				return nil, err
			}
			_, err = f.Write(data)
			if cerr := f.Close(); err == nil {
				err = cerr
			}
			if err != nil {
				return nil, err
			}
			if a.Mode != "" {
				_ = os.Chmod(p, perm) // honour mode for pre-existing files too
			}
			return mcp.Textf("wrote %d bytes to %s (chunk sha256 %x)", len(data), p, sha256.Sum256(data)), nil
		}).Danger()

	type delArgs struct {
		Path      string `json:"path"`
		Recursive bool   `json:"recursive"`
	}
	del := mcp.New("fs_delete", "Delete a file or (with recursive) a directory tree. Refuses system roots such as /, /system, /data.",
		mcp.Obj(map[string]any{
			"path":      mcp.Str("Path"),
			"recursive": mcp.Bool("Remove directories and their contents"),
		}, "path"),
		func(ctx context.Context, a delArgs) (*mcp.Result, error) {
			p, err := cleanPath(a.Path)
			if err != nil {
				return nil, err
			}
			if protected[p] {
				return nil, fmt.Errorf("refusing to delete protected path %s (use shell_exec if you really mean it)", p)
			}
			if a.Recursive {
				err = os.RemoveAll(p)
			} else {
				err = os.Remove(p)
			}
			if err != nil {
				return nil, err
			}
			return mcp.Textf("deleted %s", p), nil
		}).Danger()

	return []*mcp.Tool{list, stat, read, write, del}
}
