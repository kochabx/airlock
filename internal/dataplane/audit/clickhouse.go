package audit

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/kochabx/airlock/internal/broker/netguard"
)

// clickHouseTimeout bounds one ClickHouse insert.
const clickHouseTimeout = 5 * time.Second

// ClickHouse inserts redacted events over the ClickHouse HTTP interface.
// Concurrent writes share one HTTP POST (group commit), keeping synchronous
// fail-closed semantics without per-event request overhead.
type ClickHouse struct {
	URL      string
	Table    string
	User     string
	Password string
	Client   *http.Client

	endpoint string
	batcher  *chBatcher
}

type chBatcher struct {
	mu       sync.Mutex
	cond     *sync.Cond
	flushing bool
	pending  *chBatch
}

type chBatch struct {
	buf  []byte
	done bool
	err  error
}

// clickHouseTable is a plain [database.]table identifier: the name goes
// into the INSERT statement, so nothing else is accepted.
var clickHouseTable = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}(\.[A-Za-z_][A-Za-z0-9_]{0,63})?$`)

// clickHouseClient is shared by every sink without its own client, so
// inserts reuse keep-alive connections.
var clickHouseClient = netguard.NewClient(netguard.ClientOptions{
	Timeout: clickHouseTimeout,
})

// NewClickHouse validates the endpoint and table name.
func NewClickHouse(rawURL, table, user, password string) (ClickHouse, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" || (u.Scheme != "https" && (u.Scheme != "http" || !netguard.IsLoopbackHost(u.Hostname()))) {
		return ClickHouse{}, errors.New("audit.clickhouse.url must be https (http only for localhost)")
	}
	if !clickHouseTable.MatchString(table) {
		return ClickHouse{}, fmt.Errorf("audit.clickhouse.table %q is not a plain [database.]table name", table)
	}
	base := strings.TrimRight(rawURL, "/")
	b := &chBatcher{}
	b.cond = sync.NewCond(&b.mu)
	return ClickHouse{
		URL:      base,
		Table:    table,
		User:     user,
		Password: password,
		endpoint: base + "/?query=" + urlQuery("INSERT INTO "+table+" FORMAT JSONEachRow"),
		batcher:  b,
	}, nil
}

func (c ClickHouse) Write(ctx context.Context, event Event) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	row, err := json.Marshal(event)
	if err != nil {
		return err
	}
	if c.batcher == nil {
		if !clickHouseTable.MatchString(c.Table) {
			return errors.New("invalid clickhouse table name")
		}
		return c.postBatch(ctx, row)
	}
	row = append(row, '\n')
	b := c.batcher
	b.mu.Lock()
	if b.pending == nil {
		b.pending = &chBatch{}
	}
	mine := b.pending
	mine.buf = append(mine.buf, row...)
	for !mine.done {
		if b.flushing {
			b.cond.Wait()
			continue
		}
		b.flushing = true
		batch := b.pending
		b.pending = nil
		b.mu.Unlock()

		flushCtx, cancel := context.WithTimeout(context.Background(), clickHouseTimeout)
		err := c.postBatch(flushCtx, batch.buf)
		cancel()

		b.mu.Lock()
		b.flushing = false
		batch.err = err
		batch.done = true
		b.cond.Broadcast()
	}
	b.mu.Unlock()
	return mine.err
}

func (c ClickHouse) postBatch(ctx context.Context, payload []byte) error {
	endpoint := c.endpoint
	if endpoint == "" {
		endpoint = c.URL + "/?query=" + urlQuery("INSERT INTO "+c.Table+" FORMAT JSONEachRow")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	if c.User != "" {
		req.SetBasicAuth(c.User, c.Password)
	}
	client := c.Client
	if client == nil {
		client = clickHouseClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer netguard.DrainAndClose(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("clickhouse insert returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func urlQuery(s string) string { return url.QueryEscape(s) }
