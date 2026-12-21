package admin_test

import (
	"github.com/kochabx/airlock/internal/storage/sqlstore"
	"golang.org/x/crypto/bcrypt"
)

// Hash passwords at the minimum cost so suites creating users stay fast.
func init() { sqlstore.PasswordCost = bcrypt.MinCost }
