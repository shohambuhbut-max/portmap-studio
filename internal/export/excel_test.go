package export

import (
	"bytes"
	"testing"

	"github.com/xuri/excelize/v2"

	"adviceportmap/internal/demo"
	"adviceportmap/internal/models"
)

func TestBuildExcelWorkbook(t *testing.T) {
	summary := demo.BuildDemoSummary()
	opts := models.ExportOptions{
		IncludeEmptyPorts:   true,
		IncludeUplinkMACs:   false,
		PerSwitchSheets:     true,
		IncludeDiagnostics:  true,
		IncludeAvailableIPs: true,
	}

	raw, err := BuildExcel(summary, opts)
	if err != nil {
		t.Fatalf("BuildExcel failed: %v", err)
	}
	if len(raw) < 5000 {
		t.Fatalf("expected substantial xlsx workbook, got %d bytes", len(raw))
	}

	f, err := excelize.OpenReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("failed to reopen generated xlsx: %v", err)
	}
	defer f.Close()

	sheets := f.GetSheetList()
	wantSheets := []string{"Switch Port Map", "Overview", "SW-CORE-01", "SW-FL2", "SW-GATE", "Available IPs", "Unmatched & Notes"}
	if len(sheets) != len(wantSheets) {
		t.Fatalf("expected %d sheets (%v), got %d (%v)", len(wantSheets), wantSheets, len(sheets), sheets)
	}
	for i, ws := range wantSheets {
		if sheets[i] != ws {
			t.Errorf("sheet[%d]: expected %q, got %q", i, ws, sheets[i])
		}
	}

	// Verify Sectioned Switch Port Map starts with first switch section & Switch row
	secTitle, _ := f.GetCellValue("Switch Port Map", "A1")
	if secTitle == "" {
		t.Errorf("Switch Port Map A1 section title missing")
	}
	swTag, _ := f.GetCellValue("Switch Port Map", "A3")
	if swTag != "Switch" {
		t.Errorf("expected A3='Switch', got %q", swTag)
	}
	rows, err := f.GetRows("Switch Port Map")
	if err != nil || len(rows) < 35 {
		t.Fatalf("expected >= 35 rows in Switch Port Map, got %d (err=%v)", len(rows), err)
	}

	// Verify per-switch sheet contains all 28 ports of SW-CORE-01
	coreRows, err := f.GetRows("SW-CORE-01")
	if err != nil || len(coreRows) < 30 {
		t.Fatalf("expected >= 30 rows in SW-CORE-01 sheet, got %d (err=%v)", len(coreRows), err)
	}

	// Verify Available IPs sheet has subnet summary & free IP list
	availRows, err := f.GetRows("Available IPs")
	if err != nil || len(availRows) < 200 {
		t.Fatalf("expected >= 200 rows in Available IPs sheet, got %d (err=%v)", len(availRows), err)
	}
}
