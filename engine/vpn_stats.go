// VPN Aggregator extension to the single-peer wireguard-go device.
// This file is compiled into our private engine, never into the system client.
package device

import (
	"fmt"
	"os"
	"time"
)

// The anonymous stdout pipe belongs to the Rust parent. Never dump a config,
// keys, IPs, packets or log messages. No extra work in the packet path.
func (peer *Peer) reportVPNStats() {
	if os.Getenv("VPN_AGGREGATOR_STATS") != "1" {
		return
	}
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		peer.sessionState.Lock()
		state := peer.sessionState.current
		handshake := peer.lastHandshakeNano.Load()
		peer.sessionState.Unlock()

		_, err := fmt.Fprintf(os.Stdout, "WG1 %d %d %d %d\n",
			state, handshake, peer.rxBytes.Load(), peer.txBytes.Load())
		if err != nil {
			return
		}
		select {
		case <-peer.device.Wait():
			return
		case <-ticker.C:
		}
	}
}
