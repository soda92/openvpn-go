// Command ovpn-tcp is a temporary diagnostic: connect with the pure-Go client,
// send one TCP SYN to an intranet host and wait for a SYN/ACK.
package main

import (
	"context"
	"encoding/binary"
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
	cfgPath := flag.String("config", "", "path to an .ovpn profile")
	authPath := flag.String("auth", "", "path to a username/password file")
	dst := flag.String("dst", "172.31.68.182:8080", "TCP destination")
	flag.Parse()
	log.SetLevel(log.WarnLevel)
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
	host, portStr, _ := net.SplitHostPort(*dst)
	port := 0
	fmt.Sscanf(portStr, "%d", &port)
	fmt.Printf("TCP probe src=%s dst=%s:%d peer-id=%d\n", tun.AssignedIP(), host, port, tun.PeerID())

	pkt := tcpSYN(tun.AssignedIP().To4(), net.ParseIP(host).To4(), 40000, uint16(port))
	if _, err := tun.Write(pkt); err != nil {
		fmt.Println("write:", err)
		return
	}
	buf := make([]byte, 65535)
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		_ = tun.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := tun.Read(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			fmt.Println("read:", err)
			return
		}
		ip := net.IP(buf[12:16])
		if n >= 34 && buf[0]>>4 == 4 && buf[9] == 6 {
			ihl := int(buf[0]&0x0f) * 4
			sport := binary.BigEndian.Uint16(buf[ihl : ihl+2])
			dport := binary.BigEndian.Uint16(buf[ihl+2 : ihl+4])
			flags := buf[ihl+13]
			fmt.Printf("INBOUND %d bytes %s:%d -> %s:%d flags=0x%02x\n", n, ip, dport, net.IP(buf[16:20]), sport, flags)
			if flags&0x12 == 0x12 {
				fmt.Println("SYN/ACK RECEIVED")
				return
			}
		} else {
			fmt.Printf("INBOUND %d bytes ipver=%d proto=%d\n", n, buf[0]>>4, buf[9])
		}
	}
	fmt.Println("no SYN/ACK")
}

func tcpSYN(src, dst net.IP, sport, dport uint16) []byte {
	tcp := make([]byte, 20)
	binary.BigEndian.PutUint16(tcp[0:2], sport)
	binary.BigEndian.PutUint16(tcp[2:4], dport)
	tcp[12] = 5 << 4
	tcp[13] = 0x02 // SYN
	binary.BigEndian.PutUint16(tcp[14:16], 64240)
	binary.BigEndian.PutUint16(tcp[16:18], 0)

	pseudo := make([]byte, 12+len(tcp))
	copy(pseudo[0:4], src)
	copy(pseudo[4:8], dst)
	pseudo[9] = 6
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(tcp)))
	copy(pseudo[12:], tcp)
	binary.BigEndian.PutUint16(tcp[16:18], checksum(pseudo))

	ip := make([]byte, 20+len(tcp))
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(len(ip)))
	binary.BigEndian.PutUint16(ip[4:6], 0x2345)
	ip[8] = 64
	ip[9] = 6
	copy(ip[12:16], src)
	copy(ip[16:20], dst)
	binary.BigEndian.PutUint16(ip[10:12], checksum(ip[:20]))
	copy(ip[20:], tcp)
	return ip
}

func checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}
