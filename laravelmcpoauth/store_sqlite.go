package laravelmcpoauth

import (
	"fmt"
	"time"
	"unicode/utf8"

	"go.laravel.com/db"
)

// SQLite can store invalid UTF-8 in TEXT, and the driver interprets declared
// timestamps before scanning them. Project their raw bytes and decode here.
func storedColumns(d db.Dialect, q *db.Query, columns []string, raw []string) *db.Query {
	q = q.Select(columns...)
	for _, column := range raw {
		if d == db.SQLite {
			q = q.SelectRaw("CAST(" + d.Quote(column) + " AS BLOB)")
		} else {
			q = q.SelectRaw(d.Quote(column))
		}
	}
	return q
}

func decodeText(src any) (string, error) {
	var value string
	switch src := src.(type) {
	case []byte:
		value = string(src)
	case string:
		value = src
	default:
		return "", fmt.Errorf("invalid stored OAuth text type %T", src)
	}
	if !utf8.ValidString(value) {
		return "", fmt.Errorf("invalid UTF-8 in stored OAuth text")
	}
	return value, nil
}

type storedText string

func (s *storedText) Scan(src any) error {
	value, err := decodeText(src)
	*s = storedText(value)
	return err
}

func textPointer(value *storedText) *string {
	if value == nil {
		return nil
	}
	text := string(*value)
	return &text
}

type storedTime struct{ time.Time }

func (t *storedTime) Scan(src any) error {
	if value, ok := src.(time.Time); ok {
		t.Time = value.UTC()
		return nil
	}
	value, err := decodeText(src)
	if err != nil {
		return err
	}
	for _, layout := range []string{
		time.RFC3339Nano, "2006-01-02 15:04:05Z07:00",
		"2006-01-02 15:04:05", "2006-01-02T15:04:05",
	} {
		if instant, err := time.Parse(layout, value); err == nil {
			t.Time = instant.UTC()
			return nil
		}
	}
	return fmt.Errorf("invalid stored OAuth timestamp")
}

func timePointer(t *storedTime) *time.Time {
	if t == nil {
		return nil
	}
	return &t.Time
}
