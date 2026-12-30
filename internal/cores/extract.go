package cores

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// maxBinarySize bounds a single extracted binary (Xray/sing-box are well under this).
const maxBinarySize = 300 << 20

func extractBinary(archivePath string, spec Spec, dst string) error {
	switch spec.Archive {
	case "zip":
		return extractZip(archivePath, spec.Binary, dst)
	case "tar.gz":
		return extractTarGz(archivePath, spec.Binary, dst)
	default:
		return fmt.Errorf("unsupported archive type %q", spec.Archive)
	}
}

func extractZip(archivePath, binary, dst string) error {
	zr, err := zip.OpenReader(archivePath)
	if err != nil {
		return fmt.Errorf("open zip: %w", err)
	}
	defer zr.Close()
	for _, f := range zr.File {
		if f.FileInfo().IsDir() || filepath.Base(f.Name) != binary {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		err = writeLimited(dst, rc)
		rc.Close()
		if err != nil {
			return err
		}
		return nil
	}
	return fmt.Errorf("binary %q not found in archive", binary)
}

// extractZipFile extracts a single file from a zip archive to dst; it returns an error if the file is absent.
func extractZipFile(archivePath, name, dst string) error {
	zr, err := zip.OpenReader(archivePath)
	if err != nil {
		return err
	}
	defer zr.Close()
	for _, f := range zr.File {
		if f.FileInfo().IsDir() || filepath.Base(f.Name) != name {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		tmp := dst + ".tmp"
		err = writeLimited(tmp, rc)
		rc.Close()
		if err != nil {
			os.Remove(tmp)
			return err
		}
		if err := os.Chmod(tmp, 0o644); err != nil {
			os.Remove(tmp)
			return err
		}
		return os.Rename(tmp, dst)
	}
	return fmt.Errorf("file %q not found in archive", name)
}

func extractTarGz(archivePath, binary, dst string) error {
	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("open gzip: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read tar: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg || filepath.Base(hdr.Name) != binary {
			continue
		}
		return writeLimited(dst, tr)
	}
	return fmt.Errorf("binary %q not found in archive", binary)
}

func writeLimited(dst string, r io.Reader) error {
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	defer out.Close()
	n, err := io.Copy(out, io.LimitReader(r, maxBinarySize+1))
	if err != nil {
		return err
	}
	if n > maxBinarySize {
		return fmt.Errorf("binary exceeds %d bytes", maxBinarySize)
	}
	return nil
}
