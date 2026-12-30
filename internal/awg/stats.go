package awg

import (
	"encoding/base64"
	"encoding/hex"
	"strconv"
	"strings"
)

// parsePeerStats extracts per-peer counters from the userspace device IpcGet output.
// Keys in the result are base64 public keys (as used in panel configs).
func parsePeerStats(output string) map[string]PeerStats {
	out := map[string]PeerStats{}
	var cur string
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "public_key="):
			raw, err := hex.DecodeString(strings.TrimPrefix(line, "public_key="))
			if err != nil || len(raw) != 32 {
				cur = ""
				continue
			}
			cur = base64.StdEncoding.EncodeToString(raw)
			if _, ok := out[cur]; !ok {
				out[cur] = PeerStats{}
			}
		case cur == "":
		case strings.HasPrefix(line, "rx_bytes="):
			st := out[cur]
			st.Rx, _ = strconv.ParseInt(strings.TrimPrefix(line, "rx_bytes="), 10, 64)
			out[cur] = st
		case strings.HasPrefix(line, "tx_bytes="):
			st := out[cur]
			st.Tx, _ = strconv.ParseInt(strings.TrimPrefix(line, "tx_bytes="), 10, 64)
			out[cur] = st
		}
	}
	return out
}
