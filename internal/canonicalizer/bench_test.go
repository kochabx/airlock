package canonicalizer

import "testing"

func BenchmarkShell(b *testing.B) {
	for b.Loop() {
		if _, err := Shell(`journalctl -u orders --since "-10m" | grep -i error | tail -n 50`); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSQL(b *testing.B) {
	for b.Loop() {
		if _, err := SQL("SELECT o.id, u.name FROM orders o JOIN users u ON o.uid = u.id WHERE o.status = 'new' LIMIT 50"); err != nil {
			b.Fatal(err)
		}
	}
}
