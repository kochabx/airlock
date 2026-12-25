package canonicalizer

import (
	"fmt"
	"slices"
	"strings"
	"sync"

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

// sqlParsers reuses TiDB parsers, which are costly to build; a parser is
// used by one goroutine at a time.
var sqlParsers = sync.Pool{New: func() any { return parser.New() }}

// SQL parses exactly one MySQL statement.
func SQL(source string) (SQLFacts, error) { return SQLDialect(source, DialectMySQL) }

// SQLDialect parses exactly one statement in dialect ("" means mysql).
// Multiple statements are rejected so a second statement cannot ride along
// with an allowed one.
func SQLDialect(source, dialect string) (SQLFacts, error) {
	facts := SQLFacts{Tables: []string{}, Limit: -1}
	if len(source) > MaxCanonicalInputBytes {
		return facts, illegal("SQL longer than %d bytes", MaxCanonicalInputBytes)
	}
	switch dialect {
	case "", DialectMySQL:
	default:
		return facts, illegal("SQL dialect %q is not supported yet", dialect)
	}
	p := sqlParsers.Get().(*parser.Parser)
	statements, _, err := p.ParseSQL(source)
	sqlParsers.Put(p)
	if err != nil {
		return facts, illegal("SQL does not parse: %v", firstLine(err))
	}
	if len(statements) != 1 {
		return facts, illegal("exactly one SQL statement is allowed")
	}
	statement := statements[0]
	classifyStatement(statement, &facts)
	// Only real table references count; CTE names, aliases and column
	// qualifiers do not.
	collector := &tableCollector{}
	statement.Accept(collector)
	for _, name := range collector.tables {
		if !slices.Contains(facts.Tables, name) {
			facts.Tables = append(facts.Tables, name)
		}
	}
	// A locking read or INTO anywhere (CTE, subquery, derived table) makes
	// the whole statement a write.
	if collector.locking {
		facts.ReadOnly = false
	}
	slices.Sort(facts.Tables)
	return facts, nil
}

func classifyStatement(statement ast.StmtNode, facts *SQLFacts) {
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
		if s.Analyze && s.Stmt != nil {
			var inner SQLFacts
			classifyStatement(s.Stmt, &inner)
			if inner.StatementType != "SELECT" {
				facts.StatementType, facts.HasWhere, facts.Limit = inner.StatementType, inner.HasWhere, inner.Limit
			} else {
				facts.StatementType = "OTHER_READ"
			}
			facts.ReadOnly = false
			return
		}
		facts.StatementType, facts.ReadOnly = "OTHER_READ", !s.Analyze
	case *ast.SetStmt:
		facts.StatementType = "SET"
	case *ast.GrantStmt, *ast.GrantRoleStmt, *ast.GrantProxyStmt, *ast.RevokeStmt, *ast.RevokeRoleStmt,
		*ast.CreateUserStmt, *ast.AlterUserStmt, *ast.DropUserStmt, *ast.SetPwdStmt,
		*ast.SetRoleStmt, *ast.SetDefaultRoleStmt:
		// Privilege changes are writes of the most dangerous kind.
		facts.StatementType = "PRIVILEGE"
	case *ast.PrepareStmt, *ast.ExecuteStmt, *ast.DeallocateStmt, *ast.CallStmt:
		// Dynamic SQL and stored procedures hide the statement that runs.
		facts.StatementType = "DYNAMIC"
	case *ast.LoadDataStmt, *ast.ImportIntoStmt:
		facts.StatementType = "INSERT"
	case *ast.KillStmt, *ast.FlushStmt, *ast.ShutdownStmt, *ast.RestartStmt, *ast.AdminStmt:
		facts.StatementType = "ADMIN"
	default:
		facts.StatementType = "OTHER"
	}
}

// tableCollector gathers schema-qualified table names, skipping names that
// a WITH clause in scope defines. Scopes follow statements: a CTE name is
// visible to later CTEs of its WITH and to the statement body, never
// outside it, and a non-recursive CTE does not see itself.
type tableCollector struct {
	scopes  []map[string]bool
	tables  []string
	locking bool
}

func (c *tableCollector) cte(name string) bool {
	for _, scope := range c.scopes {
		if scope[name] {
			return true
		}
	}
	return false
}

func scoped(node ast.Node) bool {
	switch node.(type) {
	case *ast.SelectStmt, *ast.SetOprStmt, *ast.UpdateStmt, *ast.DeleteStmt, *ast.InsertStmt:
		return true
	}
	return false
}

func (c *tableCollector) Enter(node ast.Node) (ast.Node, bool) {
	if scoped(node) {
		c.scopes = append(c.scopes, map[string]bool{})
	}
	switch n := node.(type) {
	case *ast.SelectStmt:
		if !readOnlySelect(n) {
			c.locking = true
		}
	case *ast.WithClause:
		if len(c.scopes) == 0 {
			c.scopes = append(c.scopes, map[string]bool{})
		}
		scope := c.scopes[len(c.scopes)-1]
		for _, cte := range n.CTEs {
			if n.IsRecursive || cte.IsRecursive {
				scope[cte.Name.L] = true
			}
			if cte.Query != nil {
				cte.Query.Accept(c)
			}
			scope[cte.Name.L] = true
		}
		return node, true
	case *ast.TableName:
		if n.Schema.L == "" && c.cte(n.Name.L) {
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

func (c *tableCollector) Leave(node ast.Node) (ast.Node, bool) {
	if scoped(node) && len(c.scopes) > 0 {
		c.scopes = c.scopes[:len(c.scopes)-1]
	}
	return node, true
}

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
