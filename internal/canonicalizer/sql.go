package canonicalizer

import (
	"fmt"
	"slices"
	"strings"

	"github.com/pingcap/tidb/pkg/parser"
	"github.com/pingcap/tidb/pkg/parser/ast"
	"github.com/pingcap/tidb/pkg/parser/test_driver"
)

// SQL dialects. Only MySQL (8.0 syntax: CTEs, window functions, JSON
// operators) is parsed today; postgres is reserved for a later parser.
const (
	DialectMySQL    = "mysql"
	DialectPostgres = "postgres"
)

// SQLFacts is the structured form of one SQL statement. The JSON names are
// the OPA input.facts.sql contract.
type SQLFacts struct {
	StatementType string   `json:"statementType"`
	Tables        []string `json:"tables"`
	HasWhere      bool     `json:"hasWhere"`
	Limit         int      `json:"limit"` // -1 when absent or not a literal
	ReadOnly      bool     `json:"readOnly"`
}

// SQL parses exactly one MySQL statement.
func SQL(source string) (SQLFacts, error) { return SQLDialect(source, DialectMySQL) }

// SQLDialect parses exactly one statement in dialect ("" means mysql).
// Multiple statements are rejected so a second statement cannot ride along
// with an allowed one.
func SQLDialect(source, dialect string) (SQLFacts, error) {
	facts := SQLFacts{Tables: []string{}, Limit: -1}
	switch dialect {
	case "", DialectMySQL:
	default:
		return facts, illegal("SQL dialect %q is not supported yet", dialect)
	}
	statements, _, err := parser.New().ParseSQL(source)
	if err != nil {
		return facts, illegal("SQL does not parse: %v", firstLine(err))
	}
	if len(statements) != 1 {
		return facts, illegal("exactly one SQL statement is allowed")
	}
	statement := statements[0]
	switch s := statement.(type) {
	case *ast.SelectStmt:
		facts.StatementType, facts.HasWhere, facts.Limit, facts.ReadOnly = "SELECT", s.Where != nil, limit(s.Limit), readOnlySelect(s)
	case *ast.SetOprStmt:
		facts.StatementType, facts.Limit, facts.ReadOnly = "SELECT", limit(s.Limit), readOnlySetOpr(s)
	case *ast.InsertStmt:
		facts.StatementType = "INSERT"
		if s.IsReplace {
			facts.StatementType = "REPLACE"
		}
	case *ast.UpdateStmt:
		facts.StatementType, facts.HasWhere, facts.Limit = "UPDATE", s.Where != nil, limit(s.Limit)
	case *ast.DeleteStmt:
		facts.StatementType, facts.HasWhere, facts.Limit = "DELETE", s.Where != nil, limit(s.Limit)
	case ast.DDLNode:
		facts.StatementType = "DDL"
	case *ast.ShowStmt:
		facts.StatementType, facts.ReadOnly = "SHOW", true
	case *ast.ExplainStmt:
		// EXPLAIN ANALYZE runs the statement it explains.
		facts.StatementType, facts.ReadOnly = "OTHER_READ", !s.Analyze
	case *ast.SetStmt:
		facts.StatementType = "SET"
	default:
		facts.StatementType = "OTHER"
	}
	// Only real table references count; CTE names, aliases and column
	// qualifiers do not.
	collector := &tableCollector{ctes: map[string]bool{}}
	statement.Accept(collector)
	for _, name := range collector.tables {
		if !slices.Contains(facts.Tables, name) {
			facts.Tables = append(facts.Tables, name)
		}
	}
	slices.Sort(facts.Tables)
	return facts, nil
}

// tableCollector gathers schema-qualified table names, skipping names that
// a WITH clause defines.
type tableCollector struct {
	ctes   map[string]bool
	tables []string
}

func (c *tableCollector) Enter(node ast.Node) (ast.Node, bool) {
	switch n := node.(type) {
	case *ast.WithClause:
		for _, cte := range n.CTEs {
			c.ctes[cte.Name.L] = true
		}
	case *ast.TableName:
		if n.Schema.L == "" && c.ctes[n.Name.L] {
			break
		}
		name := n.Name.L
		if n.Schema.L != "" {
			name = n.Schema.L + "." + name
		}
		c.tables = append(c.tables, name)
	}
	return node, false
}

func (c *tableCollector) Leave(node ast.Node) (ast.Node, bool) { return node, true }

// readOnlySelect is false for locking reads and SELECT ... INTO OUTFILE.
func readOnlySelect(s *ast.SelectStmt) bool {
	if s.LockInfo != nil && s.LockInfo.LockType != ast.SelectLockNone {
		return false
	}
	return s.SelectIntoOpt == nil
}

func readOnlySetOpr(s *ast.SetOprStmt) bool {
	if s.SelectList == nil {
		return true
	}
	for _, node := range s.SelectList.Selects {
		switch n := node.(type) {
		case *ast.SelectStmt:
			if !readOnlySelect(n) {
				return false
			}
		case *ast.SetOprSelectList:
			if !readOnlySetOpr(&ast.SetOprStmt{SelectList: n}) {
				return false
			}
		}
	}
	return true
}

func limit(l *ast.Limit) int {
	if l == nil || l.Count == nil {
		return -1
	}
	value, ok := l.Count.(*test_driver.ValueExpr)
	if !ok {
		return -1
	}
	switch v := value.GetValue().(type) {
	case int64:
		return int(v)
	case uint64:
		if v > 1<<31 {
			return 1 << 31
		}
		return int(v)
	}
	return -1
}

// firstLine keeps parser errors short and free of the full statement.
func firstLine(err error) string {
	text, _, _ := strings.Cut(fmt.Sprint(err), "\n")
	if len(text) > 200 {
		text = text[:200]
	}
	return text
}
