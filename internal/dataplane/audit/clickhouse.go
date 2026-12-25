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
	"time"

	"github.com/kochabx/airlock/internal/broker/netguard"
)

// clickHouseTimeout bounds one ClickHouse insert.
const clickHouseTimeout = 5 * time.Second

// ClickHouse inserts redacted events over the ClickHouse HTTP interface.
// Writes are synchronous, so a failed insert fails the call closed.
type ClickHouse struct {
	URL      string
	Table    string
	User     string
	Password string
	Client   *http.Client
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
	return ClickHouse{URL: strings.TrimRight(rawURL, "/"), Table: table, User: user, Password: password}, nil
}

func (c ClickHouse) Write(ctx context.Context, event Event) error {
	if !clickHouseTable.MatchString(c.Table) {
		return errors.New("invalid clickhouse table name")
	}
	row, err := json.Marshal(event)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		c.URL+"/?query="+urlQuery("INSERT INTO "+c.Table+" FORMAT JSONEachRow"),
		bytes.NewReader(row),
	)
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
