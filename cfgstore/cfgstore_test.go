package cfgstore

import (
	"bytes"
	"errors"
	"testing"

	"src.kyanite.computer/core/ramnor"
	"src.kyanite.computer/scree"
	"src.kyanite.computer/scree/blkdev"
	"src.kyanite.computer/scree/driver"
)

func driverGeom() driver.Geometry {
	return driver.Geometry{
		TotalSize:      2 * 1024 * 1024,
		EraseBlockSize: ramEraseBlockSize,
		PageSize:       ramPageSize,
		EraseValue:     ramEraseValue,
	}
}

// newDevice returns a block device over an existing flash, so that a test can
// remount the same backing store.
func newDevice(t *testing.T, flash driver.NORFlash) blkdev.BlockDevice {
	t.Helper()
	dev, err := blkdev.NewNOR(flash)
	if err != nil {
		t.Fatalf("blkdev.NewNOR: %v", err)
	}
	return dev
}

// snapshot returns the content of a flash.
func snapshot(t *testing.T, flash *ramnor.Flash) []byte {
	t.Helper()
	buf := make([]byte, flash.Geometry().TotalSize)
	if _, err := flash.ReadAt(buf, 0); err != nil {
		t.Fatalf("ReadAt: %v", err)
	}
	return buf
}

func TestRoundTrip(t *testing.T) {
	st, err := OpenRAM(2 * 1024 * 1024)
	if err != nil {
		t.Fatalf("OpenRAM: %v", err)
	}

	// Missing key.
	if _, err := st.Get("sys.hostname"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get missing: want ErrNotFound, got %v", err)
	}

	// Set/Get.
	if err := st.Set("sys.hostname", []byte("vega")); err != nil {
		t.Fatalf("Set: %v", err)
	}
	v, err := st.Get("sys.hostname")
	if err != nil || !bytes.Equal(v, []byte("vega")) {
		t.Fatalf("Get: %q, %v", v, err)
	}

	// Overwrite.
	if err := st.Set("sys.hostname", []byte("router1")); err != nil {
		t.Fatalf("Set overwrite: %v", err)
	}
	if v, _ := st.Get("sys.hostname"); !bytes.Equal(v, []byte("router1")) {
		t.Fatalf("Get after overwrite: %q", v)
	}

	// Second key + Keys() sorted.
	if err := st.Set("sys.mgmt_ip", []byte("192.168.1.1/24")); err != nil {
		t.Fatalf("Set 2: %v", err)
	}
	keys, err := st.Keys()
	if err != nil {
		t.Fatalf("Keys: %v", err)
	}
	if len(keys) != 2 || keys[0] != "sys.hostname" || keys[1] != "sys.mgmt_ip" {
		t.Fatalf("Keys: %v", keys)
	}

	// Delete.
	if err := st.Delete("sys.mgmt_ip"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := st.Get("sys.mgmt_ip"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get after delete: want ErrNotFound, got %v", err)
	}
}

func TestPersistenceAcrossRemount(t *testing.T) {
	flash, err := ramnor.New(driverGeom())
	if err != nil {
		t.Fatalf("ramnor.New: %v", err)
	}

	// First mount: format + write.
	dev := newDevice(t, flash)
	if err := scree.Format(dev, scree.FormatOptions{}); err != nil {
		t.Fatalf("Format: %v", err)
	}
	st1, err := Open(dev)
	if err != nil {
		t.Fatalf("open 1: %v", err)
	}
	if err := st1.Set("port.0.admin", []byte("down")); err != nil {
		t.Fatalf("Set: %v", err)
	}

	// Remount the same flash: value must survive.
	st2, err := Open(newDevice(t, flash))
	if err != nil {
		t.Fatalf("open 2: %v", err)
	}
	v, err := st2.Get("port.0.admin")
	if err != nil || string(v) != "down" {
		t.Fatalf("Get after remount: %q, %v", v, err)
	}
}

func TestOpenDoesNotFormat(t *testing.T) {
	tests := []struct {
		name    string
		prepare func(t *testing.T, dev blkdev.BlockDevice)
		wantErr error // nil means the volume mounts
	}{
		{name: "blank", wantErr: scree.ErrNotFormatted},
		{name: "unreadable superblocks", prepare: func(t *testing.T, dev blkdev.BlockDevice) {
			junk := make([]byte, dev.WriteSize())
			for block := range 2 {
				if err := dev.WriteAt(block, 0, junk); err != nil {
					t.Fatalf("WriteAt(%d): %v", block, err)
				}
			}
		}, wantErr: scree.ErrCorrupt},
		{name: "formatted", prepare: func(t *testing.T, dev blkdev.BlockDevice) {
			if err := scree.Format(dev, scree.FormatOptions{}); err != nil {
				t.Fatalf("Format: %v", err)
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			flash, err := ramnor.New(driverGeom())
			if err != nil {
				t.Fatalf("ramnor.New: %v", err)
			}
			dev := newDevice(t, flash)
			if tt.prepare != nil {
				tt.prepare(t, dev)
			}
			before := snapshot(t, flash)
			_, err = Open(dev)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("Open error = %v, want %v", err, tt.wantErr)
			}
			if tt.wantErr == nil {
				return
			}
			if !bytes.Equal(snapshot(t, flash), before) {
				t.Fatal("Open wrote to a device it could not mount")
			}
		})
	}
}

// TestSetsOutlastJournal writes more values than the journal has room for.
func TestSetsOutlastJournal(t *testing.T) {
	st, err := OpenRAM(2 * 1024 * 1024)
	if err != nil {
		t.Fatalf("OpenRAM: %v", err)
	}
	const writes = 5000 // the journal holds about 2000 records
	for i := range writes {
		if err := st.Set("sys.hostname", []byte{byte(i), byte(i >> 8)}); err != nil {
			t.Fatalf("Set #%d: %v", i, err)
		}
	}
	last := writes - 1
	want := []byte{byte(last), byte(last >> 8)}
	if v, err := st.Get("sys.hostname"); err != nil || !bytes.Equal(v, want) {
		t.Fatalf("Get after %d writes = %v, %v, want %v", writes, v, err, want)
	}
}

// TestStats checks that the statistics describe the volume and follow writes.
func TestStats(t *testing.T) {
	st, err := OpenRAM(2 * 1024 * 1024)
	if err != nil {
		t.Fatalf("OpenRAM: %v", err)
	}
	before := st.Stats()
	if before.TotalBlocks != 2*1024*1024/ramEraseBlockSize || before.JournalUnits == 0 || before.Compactions != 0 {
		t.Fatalf("Stats() = %+v", before)
	}
	for i := range 100 {
		if err := st.Set("k", bytes.Repeat([]byte{byte(i)}, 400)); err != nil {
			t.Fatalf("Set #%d: %v", i, err)
		}
	}
	if after := st.Stats(); after.JournalUsedUnits < before.JournalUsedUnits+100 {
		t.Errorf("Stats() after 100 writes = %+v, was %+v", after, before)
	}
}

func TestNamespaces(t *testing.T) {
	st, err := OpenRAMPage(2*1024*1024, MaxRAMPageSize)
	if err != nil {
		t.Fatalf("OpenRAMPage: %v", err)
	}
	other, err := st.Namespace("identity")
	if err != nil {
		t.Fatalf("Namespace: %v", err)
	}
	if err := st.Set("k", []byte("config")); err != nil {
		t.Fatal(err)
	}
	if err := other.Set("k", bytes.Repeat([]byte("x"), 3000)); err != nil {
		t.Fatalf("a 3000-byte value on a 4096-byte page: %v", err)
	}
	if v, _ := st.Get("k"); string(v) != "config" {
		t.Errorf("config k = %q, want it untouched by the other namespace", v)
	}
	again, err := st.Namespace("identity")
	if err != nil {
		t.Fatal(err)
	}
	if v, err := again.Get("k"); err != nil || len(v) != 3000 {
		t.Errorf("second handle: len %d, err %v", len(v), err)
	}
	if keys, _ := other.Keys(); len(keys) != 1 {
		t.Errorf("identity keys = %v, want one", keys)
	}
	if err := other.Delete("k"); err != nil {
		t.Fatal(err)
	}
	if _, err := again.Get("k"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Get after Delete = %v, want ErrNotFound", err)
	}
	if v, err := st.Get("k"); err != nil || string(v) != "config" {
		t.Errorf("config k after the other namespace deleted its own = %q, %v", v, err)
	}
}
