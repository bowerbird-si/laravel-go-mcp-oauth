package laravelmcpoauth

import (
	"context"
	"strconv"
	"strings"
	"time"
	"unicode"

	"go.laravel.com/console"
	"go.laravel.com/date"
)

type pruneCommand struct{}

func (pruneCommand) Name() string        { return "mcp-oauth:prune" }
func (pruneCommand) Description() string { return "Prune expired MCP OAuth records" }
func (pruneCommand) Run(ctx context.Context, c *console.Console) error {
	counts, err := serviceFrom(ctx).store.prune(ctx, date.Now(ctx))
	if err != nil {
		return err
	}
	c.Linef("Removed %d pending requests, %d codes, %d tokens, %d grants, and %d clients.",
		counts.pending, counts.codes, counts.tokens, counts.grants, counts.clients)
	return nil
}

type clientsCommand struct{}

func (clientsCommand) Name() string        { return "mcp-oauth:clients" }
func (clientsCommand) Description() string { return "List MCP OAuth clients and their grant counts" }
func (clientsCommand) Run(ctx context.Context, c *console.Console) error {
	counts, err := serviceFrom(ctx).store.clientCounts(ctx)
	if err != nil {
		return err
	}
	rows := make([][]string, 0, len(counts))
	for _, row := range counts {
		name, last := "", ""
		if row.client.Name != nil {
			name = *row.client.Name
		}
		if row.client.LastUsedAt != nil {
			last = row.client.LastUsedAt.Format(time.RFC3339)
		}
		rows = append(rows, []string{cleanCell(row.client.ClientID), cleanCell(name),
			cleanCell(row.client.Family), cleanCell(row.client.Registration), strconv.Itoa(row.grants), last})
	}
	c.Table([]string{"ID", "Name", "Family", "Registration", "Grants", "Last used"}, rows)
	return nil
}

func cleanCell(value string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, value)
}
