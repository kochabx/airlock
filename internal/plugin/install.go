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
	info, err := os.Lstat(source)
	if err != nil {
		return "", err
	}
	if !info.IsDir() && (!info.Mode().IsRegular() || !strings.HasSuffix(source, ".tar.gz")) {
		return "", errors.New("expected a local plugin directory or .tar.gz archive")
	}
	if err := os.MkdirAll(directory, 0750); err != nil {
		return "", err
	}
	if info.IsDir() {
		src, err := filepath.EvalSymlinks(source)
		if err != nil {
			return "", err
		}
		dst, err := filepath.EvalSymlinks(directory)
		if err != nil {
			return "", err
		}
		src, err = filepath.Abs(src)
		if err != nil {
			return "", err
		}
		dst, err = filepath.Abs(dst)
		if err != nil {
			return "", err
		}
		relative, err := filepath.Rel(src, dst)
		if err != nil {
			return "", err
		}
		if filepath.IsLocal(relative) {
			return "", errors.New("plugin directory cannot contain the install destination")
		}
	}
	staging, err := os.MkdirTemp(directory, ".install-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(staging)
	root, err := os.OpenRoot(staging)
	if err != nil {
		return "", err
	}
	defer root.Close()
	if info.IsDir() {
		err = copyDirectory(ctx, root, source)
	} else {
		err = extractArchive(ctx, root, source)
	}
	if err != nil {
		return "", err
	}
	loaded, err := loadManifest(root, "", nil, verify, decode)
	if err != nil {
		return "", err
	}
	if _, err := CompilePolicies(ctx, []Loaded{loaded}); err != nil {
		return "", err
	}
	name := loaded.Metadata.Name
	destination, err := os.OpenRoot(directory)
	if err != nil {
		return "", err
	}
	defer destination.Close()
	lockName := ".install-" + name + ".lock"
	lock, err := destination.OpenFile(lockName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return "", fmt.Errorf("acquire plugin install lock: %w", err)
	}
	_ = lock.Close()
	defer destination.Remove(lockName)
	if _, err := destination.Lstat(name); err == nil {
		return "", fmt.Errorf("plugin %q is already installed", name)
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := destination.Rename(filepath.Base(staging), name); err != nil {
		return "", err
	}
	return name, nil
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
			if err := writeArtifact(dst, path, fs.FileMode(header.Mode), header.Size, stream); err != nil {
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
