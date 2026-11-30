# Developer diagnostics

These commands are not part of the library API. They exist to debug live
gateways, where "the tunnel says connected but the data plane is dead" needs
evidence rather than guesses. Both take a profile and a plain
`username\npassword` file:

```bash
go run ./cmd/ovpn-sit -config ~/.config/vpngui/openvpn/<id>.ovpn \
    -auth /tmp/auth.txt -seconds 150
go run ./cmd/ovpn-tcp -config ~/.config/vpngui/openvpn/<id>.ovpn \
    -auth /tmp/auth.txt -dst 172.31.68.182:8080
```

- `ovpn-sit` stays connected and logs every decrypted inbound packet plus how
  long the data channel has been idle. Use it to tell "the server stopped
  sending" from "our receive path is stuck".
- `ovpn-tcp` sends a single TCP SYN through the tunnel and waits for a SYN/ACK,
  which exercises encryption, framing and routing without involving an
  application (TeamViewer, RDP, a browser).

They are deliberately small and self-contained; treat the auth file as a
secret.
