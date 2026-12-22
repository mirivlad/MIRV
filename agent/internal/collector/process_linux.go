//go:build linux

package collector

import (
	"errors"
	"io"
	"os"
	"strconv"
	"strings"
	"syscall"
)

const (
	maxProcessScanEntries = 65536
	maxProcessStatBytes   = 4096
)

// killControlledDescendants terminates descendants of root without signaling
// the worker's process group: internal commands remain in the worker group so
// the parent can kill the whole group, but a timed-out command must not leave
// children behind while the worker continues collecting.
func killControlledDescendants(rootPID int) error {
	if rootPID <= 0 {
		return nil
	}
	children := make(map[int][]int)
	directory, err := os.Open("/proc")
	if err != nil {
		return nil
	}
	entries, err := directory.ReadDir(maxProcessScanEntries + 1)
	_ = directory.Close()
	if err != nil && !errors.Is(err, io.EOF) {
		return nil
	}
	if len(entries) > maxProcessScanEntries {
		entries = entries[:maxProcessScanEntries]
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 1 {
			continue
		}
		stat, err := readBoundedProcStat("/proc/" + entry.Name() + "/stat")
		if err != nil {
			continue
		}
		// The comm field is parenthesized and may contain spaces or ')'.
		text := string(stat)
		end := strings.LastIndexByte(text, ')')
		if end < 0 || end+2 >= len(text) {
			continue
		}
		fields := strings.Fields(text[end+2:])
		if len(fields) < 2 {
			continue
		}
		ppid, err := strconv.Atoi(fields[1])
		if err != nil {
			continue
		}
		children[ppid] = append(children[ppid], pid)
	}
	var descendants []int
	queue := []int{rootPID}
	seen := map[int]bool{rootPID: true}
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		for _, child := range children[current] {
			if seen[child] {
				continue
			}
			seen[child] = true
			descendants = append(descendants, child)
			queue = append(queue, child)
		}
	}
	var firstErr error
	// Kill leaves first, then ancestors, so no descendant is reparented before
	// it is recorded and signaled.
	for index := len(descendants) - 1; index >= 0; index-- {
		if err := syscall.Kill(descendants[index], syscall.SIGKILL); err != nil &&
			!errors.Is(err, syscall.ESRCH) && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func readBoundedProcStat(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxProcessStatBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxProcessStatBytes {
		return nil, errors.New("proc stat exceeds read bound")
	}
	return data, nil
}
