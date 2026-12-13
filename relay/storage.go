package relay

import (
	"database/sql"
	"encoding/json"
	"log"
	"time"

	_ "modernc.org/sqlite"
)

type Storage struct {
	db *sql.DB
}

func NewStorage(dbPath string) (*Storage, error) {
	db, err := sql.Open("sqlite", dbPath+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)

	_, err = db.Exec(`
		CREATE TABLE IF NOT EXISTS messages (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			room_id TEXT NOT NULL,
			data TEXT NOT NULL,
			timestamp INTEGER NOT NULL
		);
		CREATE INDEX IF NOT EXISTS idx_messages_room_ts ON messages(room_id, timestamp);

		CREATE TABLE IF NOT EXISTS inboxes (
			user_pubkey TEXT NOT NULL,
			message_id INTEGER NOT NULL,
			room_id TEXT NOT NULL,
			PRIMARY KEY (user_pubkey, message_id)
		) WITHOUT ROWID;
		CREATE INDEX IF NOT EXISTS idx_inboxes_user_room ON inboxes(user_pubkey, room_id);
	`)
	if err != nil {
		db.Close()
		return nil, err
	}

	return &Storage{db: db}, nil
}

func (s *Storage) StoreForSubscribers(subscriberPubkeys []string, roomID string, data json.RawMessage, ts int64) {
	result, err := s.db.Exec(
		"INSERT INTO messages (room_id, data, timestamp) VALUES (?, ?, ?)",
		roomID, string(data), ts,
	)
	if err != nil {
		log.Printf("storage: failed to store message for room %s: %v", roomID, err)
		return
	}

	msgID, err := result.LastInsertId()
	if err != nil {
		log.Printf("storage: failed to get message id: %v", err)
		return
	}

	if len(subscriberPubkeys) == 0 {
		return
	}

	tx, err := s.db.Begin()
	if err != nil {
		log.Printf("storage: failed to begin transaction: %v", err)
		return
	}

	stmt, err := tx.Prepare("INSERT OR IGNORE INTO inboxes (user_pubkey, message_id, room_id) VALUES (?, ?, ?)")
	if err != nil {
		tx.Rollback()
		log.Printf("storage: failed to prepare inbox insert: %v", err)
		return
	}
	defer stmt.Close()

	for _, pk := range subscriberPubkeys {
		_, err := stmt.Exec(pk, msgID, roomID)
		if err != nil {
			tx.Rollback()
			log.Printf("storage: failed to add inbox entry for %s: %v", pk[:16], err)
			return
		}
	}

	if err := tx.Commit(); err != nil {
		log.Printf("storage: failed to commit inbox entries: %v", err)
	}
}

func (s *Storage) GetMessages(userPubkey, roomID string, since int64) ([]json.RawMessage, error) {
	rows, err := s.db.Query(`
		SELECT m.data FROM inboxes i
		JOIN messages m ON m.id = i.message_id
		WHERE i.user_pubkey = ? AND i.room_id = ? AND m.timestamp > ?
		ORDER BY m.timestamp`,
		userPubkey, roomID, since,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var messages []json.RawMessage
	for rows.Next() {
		var data string
		if err := rows.Scan(&data); err != nil {
			return nil, err
		}
		messages = append(messages, json.RawMessage(data))
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return messages, nil
}

func (s *Storage) EvictOlderThan(maxAge time.Duration) (int64, error) {
	cutoff := time.Now().Add(-maxAge).UnixMilli()

	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}

	_, err = tx.Exec(`
		DELETE FROM inboxes WHERE message_id IN (
			SELECT id FROM messages WHERE timestamp < ?
		)`, cutoff)
	if err != nil {
		tx.Rollback()
		return 0, err
	}

	result, err := tx.Exec("DELETE FROM messages WHERE timestamp < ?", cutoff)
	if err != nil {
		tx.Rollback()
		return 0, err
	}

	if err := tx.Commit(); err != nil {
		return 0, err
	}

	return result.RowsAffected()
}

func (s *Storage) Close() error {
	return s.db.Close()
}
