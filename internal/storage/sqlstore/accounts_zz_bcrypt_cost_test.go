package sqlstore

import (
	"golang.org/x/crypto/bcrypt"
)

// Hash passwords at the minimum cost so suites creating users stay fast.
func init() { PasswordCost = bcrypt.MinCost }
