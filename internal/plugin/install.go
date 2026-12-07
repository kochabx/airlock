package plugin

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const maxArtifactBytes = 512 << 20
const maxArtifactEntries = 10000

// Install stages an artifact, validates it without granting capabilities, and publishes it.
func Install(ctx context.Context, directory, source string, verify Verifier, decode Decoder) (string, error) {
	staged, err := stage(ctx, directory, source, verify, decode)
	if err != nil {
		return "", err
	}
	defer staged.discard()
	unlock, err := lockPlugin(staged.dir, staged.name)
	if err != nil {
		return "", err
	}
	defer unlock()
	if _, err := staged.dir.Lstat(staged.name); err == nil {
		return "", fmt.Errorf("plugin %q is already installed; use upgrade", staged.name)
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := staged.dir.Rename(staged.staging, staged.name); err != nil {
		return "", err
	}
	return staged.name, nil
}

// Upgrade replaces an installed plugin with a new artifact of the same name.
// The new version is fully staged, verified and its policy compiled before
// the old one is touched; the swap keeps a backup and puts it back if any
// step fails, so a failed upgrade leaves the previous version in place.
func Upgrade(ctx context.Context, directory, source string, verify Verifier, decode Decoder) (string, error) {
	staged, err := stage(ctx, directory, source, verify, decode)
	if err != nil {
		return "", err
	}
	defer staged.discard()
	name := staged.name
	unlock, err := lockPlugin(staged.dir, name)
	if err != nil {
		return "", err
	}
	defer unlock()
	if info, err := staged.dir.Lstat(name); errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("plugin %q is not installed; use install", name)
	} else if err != nil {
		return "", err
	} else if !info.IsDir() {
		return "", fmt.Errorf("plugin %q is not a directory", name)
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	backup := ".backup-" + name + "-" + filepath.Base(staged.staging)
	if err := staged.dir.Rename(name, backup); err != nil {
		return "", err
	}
	if err := upgradeSwap(staged.dir, staged.staging, name); err != nil {
		if rollback := staged.dir.Rename(backup, name); rollback != nil {
			return "", fmt.Errorf(
				"upgrade failed (%w) and rollback failed: %w; previous version kept at %s",
				err,
				rollback,
				backup,
			)
		}
		return "", fmt.Errorf("upgrade failed, previous version restored: %w", err)
	}
	_ = staged.dir.RemoveAll(backup)
	return name, nil
}

// upgradeSwap publishes the staged directory; tests replace it to inject a
// failure between moving the old version aside and publishing the new one.
var upgradeSwap = func(dir *os.Root, staging, name string) error { return dir.Rename(staging, name) }

// Uninstall removes an installed plugin. A plugin still listed in
// plugins.enabled is kept unless force is set, so a running configuration
// does not lose a dependency by accident. The directory is first renamed
// away under the plugin lock, so it disappears atomically.
func Uninstall(directory, name string, enabled []string, force bool) error {
	if !identifier.MatchString(name) {
		return fmt.Errorf("invalid plugin name %q", name)
	}
	if slices.Contains(enabled, name) && !force {
		return fmt.Errorf(
			"plugin %q is enabled in plugins.enabled; remove it from the configuration first or pass --force",
			name,
		)
	}
	dir, err := os.OpenRoot(directory)
	if err != nil {
		return err
	}
	defer dir.Close()
	unlock, err := lockPlugin(dir, name)
	if err != nil {
		return err
	}
	defer unlock()
	info, err := dir.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("plugin %q is not installed", name)
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("plugin %q is not a directory", name)
	}
	trash, err := os.MkdirTemp(directory, ".remove-"+name+"-")
	if err != nil {
		return err
	}
	_ = os.Remove(trash)
	if err := dir.Rename(name, filepath.Base(trash)); err != nil {
		return err
	}
	return dir.RemoveAll(filepath.Base(trash))
}

// lockPlugin takes the per-plugin lock shared by install, upgrade and
// uninstall. It is a kernel file lock: a crash releases it, so no stale
// lock file can block later runs.
func lockPlugin(dir *os.Root, name string) (func(), error) {
	lockName := ".install-" + name + ".lock"
	lock, err := dir.OpenFile(lockName, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, fmt.Errorf("open plugin lock: %w", err)
	}
	if err := flock(lock); err != nil {
		_ = lock.Close()
		return nil, fmt.Errorf("acquire plugin lock (another install, upgrade or uninstall is running): %w", err)
	}
	return func() { _ = lock.Close() }, nil
}

// staged is a validated artifact waiting in the plugin directory.
type staged struct {
	dir     *os.Root
	staging string // directory name inside dir
	name    string
}

func (s staged) discard() {
	_ = s.dir.RemoveAll(s.staging)
	_ = s.dir.Close()
}

// stage copies or extracts the artifact into a staging directory next to
// the installed plugins, then verifies its signature and manifest and
// compiles its policy. Nothing installed is touched.
func stage(ctx context.Context, directory, source string, verify Verifier, decode Decoder) (staged, error) {
	info, err := os.Lstat(source)
	if err != nil {
		return staged{}, err
	}
	if !info.IsDir() && (!info.Mode().IsRegular() || !strings.HasSuffix(source, ".tar.gz")) {
		return staged{}, errors.New("expected a local plugin directory or .tar.gz archive")
	}
	if err := os.MkdirAll(directory, 0750); err != nil {
		return staged{}, err
	}
	if info.IsDir() {
		if err := checkNotNested(source, directory); err != nil {
			return staged{}, err
		}
	}
	dir, err := os.OpenRoot(directory)
	if err != nil {
		return staged{}, err
	}
	staging, err := os.MkdirTemp(directory, ".install-")
	if err != nil {
		_ = dir.Close()
		return staged{}, err
	}
	out := staged{dir: dir, staging: filepath.Base(staging)}
	fail := func(err error) (staged, error) {
		out.discard()
		return staged{}, err
	}
	root, err := os.OpenRoot(staging)
	if err != nil {
		return fail(err)
	}
	defer root.Close()
	if info.IsDir() {
		err = copyDirectory(ctx, root, source)
	} else {
		err = extractArchive(ctx, root, source)
	}
	if err != nil {
		return fail(err)
	}
	loaded, err := loadManifest(root, "", nil, verify, decode)
	if err != nil {
		return fail(err)
	}
	if _, err := CompilePolicies(ctx, []Loaded{loaded}); err != nil {
		return fail(err)
	}
	out.name = loaded.Metadata.Name
	if !identifier.MatchString(out.name) {
		return fail(fmt.Errorf("invalid plugin name %q", out.name))
	}
	return out, nil
}

// checkNotNested refuses a source directory that contains the destination.
func checkNotNested(source, directory string) error {
	src, err := filepath.EvalSymlinks(source)
	if err != nil {
		return err
	}
	dst, err := filepath.EvalSymlinks(directory)
	if err != nil {
		return err
	}
	if src, err = filepath.Abs(src); err != nil {
		return err
	}
	if dst, err = filepath.Abs(dst); err != nil {
		return err
	}
	relative, err := filepath.Rel(src, dst)
	if err != nil {
		return err
	}
	if filepath.IsLocal(relative) {
		return errors.New("plugin directory cannot contain the install destination")
	}
	return nil
}

type artifactBudget struct {
	entries int
	bytes   int64
}

func (b *artifactBudget) add(size int64) error {
	if size < 0 || b.entries >= maxArtifactEntries || size > maxArtifactBytes-b.bytes {
		return errors.New("plugin artifact exceeds installation limits")
	}
	b.entries++
	b.bytes += size
	return nil
}

func copyDirectory(ctx context.Context, dst *os.Root, path string) error {
	src, err := os.OpenRoot(path)
	if err != nil {
		return err
	}
	defer src.Close()
	var budget artifactBudget
	return fs.WalkDir(src.FS(), ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if name == "." {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.IsDir() {
			if err := budget.add(0); err != nil {
				return err
			}
			return dst.MkdirAll(name, 0750)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("unsupported plugin entry %q", name)
		}
		if err := budget.add(info.Size()); err != nil {
			return err
		}
		input, err := src.Open(name)
		if err != nil {
			return err
		}
		defer input.Close()
		return writeArtifact(dst, name, info.Mode(), info.Size(), input)
	})
}

func extractArchive(ctx context.Context, dst *os.Root, path string) error {
	//nolint:gosec // G304: user-supplied plugin archive path
	input, err := os.Open(path)
	if err != nil {
		return err
	}
	defer input.Close()
	zip, err := gzip.NewReader(input)
	if err != nil {
		return err
	}
	defer zip.Close()
	stream := tar.NewReader(zip)
	var budget artifactBudget
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		header, err := stream.Next()
		if errors.Is(err, io.EOF) {
			// Finish the gzip stream so corrupt trailers are reported before publishing.
			const maxPadding = 1 << 20
			tail, err := io.ReadAll(io.LimitReader(zip, maxPadding+1))
			if err != nil {
				return err
			}
			if len(tail) > maxPadding || slices.ContainsFunc(tail, func(b byte) bool { return b != 0 }) {
				return errors.New("invalid trailing data in plugin archive")
			}
			return nil
		}
		if err != nil {
			return err
		}
		path := filepath.FromSlash(header.Name)
		if !filepath.IsLocal(path) {
			return fmt.Errorf("invalid plugin archive path %q", header.Name)
		}
		if err := budget.add(header.Size); err != nil {
			return err
		}
		switch header.Typeflag {
		case tar.TypeDir:
			if err := dst.MkdirAll(path, 0750); err != nil {
				return err
			}
		case tar.TypeReg:
			//nolint:gosec // G115: masked to permission bits
			if err := writeArtifact(dst, path, fs.FileMode(header.Mode&0o777), header.Size, stream); err != nil {
				return err
			}
		default:
			return fmt.Errorf("unsupported plugin archive entry %q", header.Name)
		}
	}
}

func writeArtifact(dst *os.Root, path string, mode fs.FileMode, size int64, input io.Reader) error {
	if err := dst.MkdirAll(filepath.Dir(path), 0750); err != nil {
		return err
	}
	output, err := dst.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600|mode.Perm()&0100)
	if err != nil {
		return err
	}
	_, copyErr := io.CopyN(output, input, size)
	return errors.Join(copyErr, output.Close())
}
