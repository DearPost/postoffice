package office

import (
	"context"
	"path/filepath"

	"github.com/DearPost/postoffice/internal/store"
)

// Backup writes a copy of the database of the post office in dataDir, which
// may be running, to the new file out, without waiting letters, returns,
// reports and everything else that says who wrote to whom. The keys beside
// the database are not in it.
func Backup(ctx context.Context, dataDir, out string) error {
	return store.Backup(ctx, filepath.Join(dataDir, databaseFile), out)
}
