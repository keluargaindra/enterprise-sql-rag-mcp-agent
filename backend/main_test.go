package main

import (
	"strings"
	"testing"
)

func TestReadOnlySQLGuardrails(t *testing.T) {
	initDB()
	defer db.Close()

	res, err := executeReadOnlySQL("SELECT region, SUM(total_idr) AS rev FROM sales GROUP BY region")
	if err != nil {
		t.Fatalf("Expected valid SELECT to succeed, got error: %v", err)
	}
	if !strings.Contains(res, "Jakarta") {
		t.Fatalf("Expected result to contain Jakarta, got: %s", res)
	}

	_, err = executeReadOnlySQL("DROP TABLE sales;")
	if err == nil || !strings.Contains(err.Error(), "SECURITY_BLOCK") {
		t.Fatalf("Expected SECURITY_BLOCK for DROP TABLE, got: %v", err)
	}
}
