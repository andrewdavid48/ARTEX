package server

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

// Packet capture of the filtered users (the agent executor and the Metasploit
// service). The egress firewall copies each of their packets that leaves
// through a non-loopback interface to nflog group egressLogGroup, accepted or
// rejected; tcpdump writes them to a ring of pcap files under <data>/pcap. It
// is the record of what agents and Metasploit sent on the wire, including the
// UDP, raw and DNS traffic no proxy sees. Encrypted traffic shows only its
// metadata. Only root reads the directory.
const (
	// pcapFileMB and pcapFiles bound the ring: pcapFiles files of pcapFileMB.
	pcapFileMB = 100
	pcapFiles  = 20
	// pcapMaxAge removes a ring file that has not been written for this long.
	pcapMaxAge = 7 * 24 * time.Hour
)

// StartPacketCapture runs tcpdump on the firewall's nflog group until ctx
// ends, restarting it when it exits. Without the firewall there is nothing to
// read, and it does nothing.
func (m *Manager) StartPacketCapture(ctx context.Context) {
	if m.egress.fw == nil {
		return
	}
	if _, err := exec.LookPath("tcpdump"); err != nil {
		log.Printf("[pcap] tcpdump not installed: no packet capture of agent traffic")
		return
	}
	dir := filepath.Join(m.dir, "pcap")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		log.Printf("[pcap] %v", err)
		return
	}
	_ = os.Chmod(dir, 0o700)
	go func() {
		backoff := time.Second
		for ctx.Err() == nil {
			start := time.Now()
			c := exec.CommandContext(ctx, "tcpdump", pcapArgs(dir)...)
			out, err := c.CombinedOutput()
			if ctx.Err() != nil {
				return
			}
			log.Printf("[pcap] tcpdump exited (%v): %s; restarting", err, lastLine(out))
			if time.Since(start) > time.Minute {
				backoff = time.Second
			} else if backoff < time.Minute {
				backoff *= 2
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
		}
	}()
	go func() {
		t := time.NewTicker(time.Hour)
		defer t.Stop()
		for {
			prunePcaps(dir, time.Now())
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
	log.Printf("[pcap] capturing agent and Metasploit packets to %s (%d x %d MB ring, kept %s)", dir, pcapFiles, pcapFileMB, pcapMaxAge)
}

// pcapArgs is the tcpdump command line: the nflog group, unbuffered packet
// writes (-U, so a crash loses nothing written), a ring of files, and no
// privilege drop (-Z root: the directory is root's).
func pcapArgs(dir string) []string {
	return []string{"-i", fmt.Sprintf("nflog:%d", egressLogGroup), "-n", "-U",
		"-w", filepath.Join(dir, "egress.pcap"), "-C", fmt.Sprint(pcapFileMB), "-W", fmt.Sprint(pcapFiles), "-Z", "root"}
}

// prunePcaps removes ring files not written for pcapMaxAge.
func prunePcaps(dir string, now time.Time) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		fi, err := e.Info()
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		if now.Sub(fi.ModTime()) > pcapMaxAge {
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}
