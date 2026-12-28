package database

import "context"

type PendingIcon struct {
	ReleaseID string
	FileID    string
}

func (r *SQLiteRepository) MissingIcons(ctx context.Context) ([]PendingIcon, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT MIN(release_id), icon_file_id FROM managed_app_states
        WHERE assignment_removed_at IS NULL AND desired_action='install' AND icon_file_id IS NOT NULL
        AND NOT EXISTS (SELECT 1 FROM app_icons WHERE file_id=icon_file_id)
        GROUP BY icon_file_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []PendingIcon
	for rows.Next() {
		var icon PendingIcon
		if err := rows.Scan(&icon.ReleaseID, &icon.FileID); err != nil {
			return nil, err
		}
		result = append(result, icon)
	}
	return result, rows.Err()
}

// An assignment may have changed while the HTTP request was in flight.
func (r *SQLiteRepository) StoreAppIcon(ctx context.Context, fileID string, png []byte) error {
	_, err := r.db.ExecContext(ctx, `INSERT OR IGNORE INTO app_icons(file_id,png)
        SELECT ?,? WHERE EXISTS (SELECT 1 FROM managed_app_states
        WHERE icon_file_id=? AND assignment_removed_at IS NULL AND desired_action='install')`, fileID, png, fileID)
	return err
}

func (r *SQLiteRepository) GetAppIcon(ctx context.Context, fileID string) ([]byte, error) {
	var data []byte
	err := r.db.QueryRowContext(ctx, `SELECT png FROM app_icons WHERE file_id=?`, fileID).Scan(&data)
	return data, err
}
