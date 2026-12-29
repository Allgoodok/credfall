// Package ssh finds SSH credentials.
package ssh

import (
	"path/filepath"

	"github.com/Allgoodok/keyfall/internal/keyfile"
	"github.com/Allgoodok/keyfall/internal/scan"
)

// Keys reads every regular file in ~/.ssh and classifies it by content.
//
// The bytes of each file are dropped as soon as it has been classified.
func Keys(r *scan.Reader) keyfile.Result {
	dir := filepath.Join(r.Home().Dir, ".ssh")
	var files []keyfile.File
	index := map[string]int{}
	for _, name := range r.List(dir) {
		path := filepath.Join(dir, name)
		f, status := r.Read(path)
		switch status {
		case scan.OK:
			index[f.Real] = len(files)
			files = append(files, keyfile.File{
				Path:   path,
				Mode:   f.Mode,
				Blocks: keyfile.Parse(f.Data),
			})
		case scan.Duplicate:
			if i, ok := index[f.Real]; ok {
				files[i].Aliases = append(files[i].Aliases, path)
			}
		}
	}
	return keyfile.Pair(files)
}
