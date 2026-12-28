//go:build unix

package daemon

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
)

const (
	minFreeDiskBytes   uint64 = 2 << 30   // 2 GiB
	minFreeMemoryBytes uint64 = 256 << 20 // 256 MiB
)

func checkHostResources(dir string) error {
	if err := checkFreeDisk(dir, minFreeDiskBytes); err != nil {
		return err
	}
	if err := checkMemoryHeadroom(minFreeMemoryBytes); err != nil {
		return err
	}
	return nil
}

func checkFreeDisk(dir string, minBytes uint64) error {
	if dir == "" {
		dir = "/"
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return nil
	}
	avail := st.Bavail * uint64(st.Bsize)
	if avail < minBytes {
		return fmt.Errorf("%w: free disk on %s is %d MiB (minimum %d MiB required)",
			ErrResourceSaturated, dir, avail/(1<<20), minBytes/(1<<20))
	}
	return nil
}

// checkMemoryHeadroom reads /proc/meminfo on Linux to ensure available RAM is
// above minBytes. On platforms without /proc/meminfo, it returns nil.
func checkMemoryHeadroom(minBytes uint64) error {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()

	var availKB uint64
	var found bool
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "MemAvailable:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			if kb, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
				availKB = kb
				found = true
			}
		}
		break
	}
	if found && availKB*1024 < minBytes {
		return fmt.Errorf("%w: available memory is %d MiB (minimum %d MiB required)",
			ErrResourceSaturated, availKB/1024, minBytes/(1<<20))
	}
	return nil
}
