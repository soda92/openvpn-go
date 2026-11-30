// Command ovpn-sit is a temporary diagnostic: it stays connected with the
// pure-Go client and logs every decrypted inbound packet and liveness state.
package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/apex/log"

	"github.com/soda92/openvpn-go/pkg/config"
	"github.com/soda92/openvpn-go/pkg/tunnel"
)

func main() {
	debug := flag.Bool("debug", true, "enable protocol debug logging")
	cfgPath := flag.String("config", "", "path to an .ovpn profile")
	authPath := flag.String("auth", "", "path to a username/password file")
	seconds := flag.Int("seconds", 150, "how long to stay connected")
	flag.Parse()
	if *debug {
		log.SetLevel(log.DebugLevel)
	}
	if *cfgPath == "" || *authPath == "" {
		fmt.Fprintln(os.Stderr, "-config and -auth are required")
		os.Exit(2)
	}
	opts, err := config.ReadConfigFile(*cfgPath)
	if err != nil {
		panic(err)
	}
	data, err := os.ReadFile(*authPath)
	if err != nil {
		panic(err)
	}
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	opts.Username, opts.Password = strings.TrimSpace(lines[0]), strings.TrimRight(lines[1], "\r")
	opts.Cipher, opts.Auth, opts.LinkMTU = "AES-256-GCM", "SHA1", 1557

	cfg := config.NewConfig(config.WithOpenVPNOptions(opts))
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	tun, err := tunnel.Start(ctx, &net.Dialer{}, cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "tunnel:", err)
		os.Exit(1)
	}
	defer tun.Close()
	fmt.Printf("SIT connected ip=%s gw=%s peer=%d ping=%d restart=%d\n",
		tun.AssignedIP(), tun.Gateway(), tun.PeerID(), tun.PingInterval(), tun.PingRestart())

	buf := make([]byte, 65535)
	deadline := time.Now().Add(time.Duration(*seconds) * time.Second)
	lastLog := time.Now()
	for time.Now().Before(deadline) {
		_ = tun.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := tun.Read(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				if time.Since(lastLog) > 20*time.Second {
					fmt.Printf("SIT idle lastActivity=%s\n", time.Since(tun.LastActivity()).Round(time.Second))
					lastLog = time.Now()
				}
				continue
			}
			fmt.Printf("SIT read error: %v\n", err)
			return
		}
		fmt.Printf("SIT INBOUND %d bytes ipver=%d proto=%d\n", n, buf[0]>>4, buf[9])
		lastLog = time.Now()
	}
	fmt.Println("SIT done")
}
