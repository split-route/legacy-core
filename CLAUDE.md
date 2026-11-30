# CLAUDE.md

`split-route/legacy-core` (legacy: fixes only, the rewrite lives in `split-route/core`): the cross-platform engine behind the Split Route apps (macOS, later Android, iOS, Linux,
Windows). It runs sing-box in-process, so every protocol sing-box supports is a tunnel, and routes traffic by
lists. It stores nothing and has no UI; apps own storage, secrets and platform glue. It runs inside privileged
processes (a root service, a VPN service), so correctness and safety beat features. See `docs/architecture.md`.

## Layout

| Path | Role |
|------|------|
| `config.go`, `build.go` | `Config` and its validation (untrusted tunnel options are checked here); `Build` turns a Config into a sing-box config, purely and deterministically |
| `engine.go` | `Engine`: one sing-box instance; `Start`, `Stop`, `Reload`, `Status`, `Events`, challenges, `Test` (one timed request through a loaded tunnel) |
| `stats.go` | `Stats` and the tracker behind `Engine.Stats`: bytes carried, direct and through a server, and the fastest second; attached only when `Config.Stats` is on |
| `ruleset/` | One list as sing-box source rule-set files, written in place so sing-box reloads them |
| `rules/` | Entries (CIDR, domain, suffix, AS number), parsing and validation, actions |
| `lists/` | List files, hosts files, domain sets; release downloads with `SHA256SUMS` and limits |
| `importers/openvpn/` | `.ovpn` to sing-box's OpenVPN client options, fail-closed |
| `importers/links/` | Share links (vless, vmess, trojan, ss, hysteria2, tuic, anytls), base64 link lists, wg-quick WireGuard files (`wireguard.go`; AmneziaWG is refused by name) and sing-box JSON (those outbounds plus socks, http, ssh, hysteria, snell, and a WireGuard or OpenConnect endpoint) to outbound options; per-node fail-closed, partial results |

## Rules

- `rules`, `lists`, `ruleset` and `importers/...` must not import sing-box: they stay cheap to depend on and test.
- Every list is two files (`<id>.json`, plus a names-only `<id>.dns.json` unless it blocks): sing-box treats IP
  entries in a DNS rule's rule-set as a deprecated answer filter. Write them in place (truncate and write), never
  by rename: sing-box reloads a rewritten file and doesn't notice a replaced one.
- All traffic no list names goes to one selector (`selected`) holding every tunnel, with `interrupt_exist_connections`.
  `Build` does not depend on `Config.Default`: the choice is made at run time (`Engine.Select`, and after every
  `Start`, because sing-box would otherwise use the first member or a cached selection; the config has no cache
  file for that reason). So switching the default tunnel never restarts the engine. Starting proxy tunnels is
  fast (about 30 ms for 5, 130 ms for 500; a restart 50 to 180 ms): keep it that way, `TestRestartAndStartAreFast...`.
- `Config.Final` is the route of what no list matched (direct, block via a last `reject` rule, a named tunnel, or the selector by default). Unlike the default tunnel it is in the built config, so changing it restarts the engine.
- `DNS.Type` ("" or udp, tcp, tls, https with path /dns-query, quic) decides how `DNS.Remote` (an IP address with no zone and not loopback, unspecified, multicast, link-local, reserved or IPv4-mapped: `ValidResolverIP`, also used for the bootstrap) is asked: one server for the selector and one per named tunnel (`remoteServer` in `build.go`); `Inbound.Stack` (system, gvisor, mixed) and `Inbound.MTU` (0 or 1280-`MaxTunMTU`, 9000) are the tun's and refused in proxy mode. `TestBuiltTunConfigIsAcceptedBySingBox` builds a real sing-box instance for each (no root needed), `TestRemoteDNSServerFollowsTheConfiguredTypeAndAddress` pins the servers.
- `Tunnel.Via` (another tunnel's ID) and the engine-owned `"shadowtls"` object of a server's options (`chain.go`) are the only sources of a `detour`: `Build` writes it (`t-<via>`, or the ShadowTLS outbound `stls/t-<id>`, a tag no tunnel ID can be, which then detours through the hop), `detour` in options stays refused at any depth and spelling, and the `shadowtls` key is accepted only with that exact spelling, only on shadowsocks, vmess, trojan and vless, with only `version` (1-3), `password` (needed for 2 and 3) and `server_name` (a host name), and, for shadowsocks, only with `udp_over_tcp` on; the outbound is built from those fields, never copied. `CheckChains` (also used by the service and the apps) allows chains of vless, vmess, trojan and shadowsocks only, at most `MaxChainHops` (3) hops, no loop; `Build` and `Validate` refuse the rest. A server with a detour gets no `domain_resolver` (sing-box then leaves its name to the hop). `importers/links` imports a sing-box shadowtls outbound that another outbound goes through as that server's `shadowtls` object and refuses what it can't hold. `TestEngineStartsChainsAndShadowTLS` builds and starts the real engine for each shape.
- `Config.BlockQUIC` adds a `reject` rule for UDP port 443 after every list and before the final route: the engine reads names from QUIC, but a handshake it can't read (or a browser that keeps old sessions) hides one, and a block list then misses it. The browser falls back to TCP, where the name is in the TLS handshake. Only QUIC no list matched is refused.
- `Config.BlockSTUN` adds a `reject` rule for sniffed `protocol: stun` right after the sniff rule (so before any list): WebRTC's address probe can't show the real address while the page's traffic goes through a tunnel. It is a privacy rule, not a list's, so the app applies it with the lists off too. `Config.TLSFingerprint` (one of `TLSFingerprints`, validated) turns uTLS on with that browser handshake for vless, vmess and trojan tunnels that use TLS and chose none (`applyFingerprint` in `build.go`): a fingerprint in a tunnel's own options always wins, and QUIC protocols never get one. `TestEngineStartsWithATLSFingerprintAndSTUNBlock` starts the real engine with every fingerprint on each of the three protocols.
- `Config.BlockIPv6` (tun mode): an IPv6 address on the tun (so the system sends IPv6 into it), a `reject` for `ip_version: 6` after the LAN rule, and a DNS rule (`predefined`, NOERROR) that answers AAAA questions empty. Never a global `dns.strategy: ipv4_only`: `domain_resolver` lookups use the default strategy, so it would reach the engine's own lookups of servers' names (sing-box `Router.Lookup` skips DNS rules when a resolver is named, but not the default strategy). `TestBuiltTunConfigIsAcceptedBySingBox` creates a real sing-box instance from the built tun config (no root needed to create it) and `TestSingBoxAcceptanceTestCatchesABadRule` is its control.
- `RouteTest` (`routetest.go`) walks the route rules of `Build`'s own output in order for a TCP connection to a name or address, evaluating each list's rule-set file with sing-box's headless rules; it never re-implements the order. `Engine.Fetch` makes one https GET through the selector (the selected tunnel) and caps the body; the caller owns the address.
- `Config.Stats` attaches a `statsTracker` (a sing-box `ConnectionTracker`) as the engine starts, because sing-box can neither add one to a running router (a data race) nor remove one: turning it on while the engine runs restarts it (`Reload`), turning it off keeps the tracker but it wraps nothing and its sampler stops. It counts per outbound class (the `direct` outbound or everything else) and the fastest second, and never records where traffic went. A connection a rule rejects never reaches a tracker.
- The tunnel protocols are `protocols` in `config.go`: the proxies (vless, vmess, trojan, shadowsocks, hysteria2, tuic, anytls, hysteria, socks, http, ssh, snell), WireGuard (an endpoint with no session: ready, never connected; `system` is forced off), and the login sessions OpenVPN and OpenConnect (`session: true`, `HasSession`; `session.go` drives both behind one interface: status, answer, cancel). OpenConnect (`openconnect.go`) refuses by name what runs a program or needs a browser (`csd`, `hip`, `tncc`, `fortinet_host_check`, an `oidc` token), `allow_insecure_crypto`, a stored `cookie`/`form_entries`, and, in `CheckTunnel` only, a stored `username`/`password` (the daemon adds the sign-in in memory); a browser challenge fails the tunnel with a plain reason and is cancelled once; a form is answered by `fillForm`. Left out on purpose: ShadowTLS (only useful as a `detour`, which is refused), naive and Tor (they need build tags with C libraries), Tailscale (a login, node state on disk and a node on someone's tailnet), ShadowsocksR (a stub in sing-box). `TestNewProtocolsStart` starts the real engine on each protocol's options and on the extras (TLS min/max version, fragment, multiplex brutal, QUIC and gRPC transport settings, hop ports).
- `TunnelEndpoint` (`endpoint.go`) reads a tunnel's server (host, port, UDP-only; a WireGuard tunnel's first peer) from its protocol and options, for apps that time a TCP connect or a ping to the server itself.
- Entries are typed by a prefix (`rules/entry.go`): a bare name is the domain and its subdomains, and `full:`, `keyword:` (3+ characters), `regexp:` (must compile and must not match the empty name), `port:` (one or `a-b`), `app:` (an absolute path; matched as the path and everything under it, after any prefix, because the system reports a program's real location, which for some Apple apps is a cryptex path) and `process:` (a program name). `app:` and `process:` are never read from a shared list (`lists.ParseText` skips them): they name programs on one Mac. `ruleset.Source(es, false)`, the names-only DNS twin, keeps only names. A list that names programs sets `List.Programs`, which turns on `route.find_process`; that is the one thing about a list's entries the built config depends on, so it restarts the engine when it flips. `TestTypedEntriesMatchInSingBox` checks each kind against sing-box's own rule code. A custom list is a `RuleSpec` (`rulebuilder.go`): sing-box's field names, `mode` or/and, `invert`, plus `applications`; `CompileRules` builds sing-box's binary rule-set from it (one default rule per field, joined as a logical rule only when it has to be), `NormalizeRuleSet` takes a shared `.srs` (kept byte for byte) or JSON source, and `RuleSetFiles` gives the engine its `<id>.srs` and the names-only `.dns.json` twin. `List.Binary` makes `Build` declare the list's rule-set as `binary`. Matching is tested with sing-box's own rule code.
- A rule built from fields may also have `protocol` (what the engine sniffs: bittorrent, quic, stun, tls, http, ssh, rdp, ntp, dtls), `client` (chromium, safari, firefox, quic-go, unknown) and `ip_version` (4 or 6). sing-box allows these in route rules only, never in a rule-set (`DefaultHeadlessRule` has no such fields), so `RuleSpec.RouteMatch` gives them to `List.Match` and `Build` puts them in the list's route rule (`matchRule`): "and" is one rule with every field, "or" a logical rule with one rule per field (and the list's rule-set when it has one), invert on the whole; the file is compiled without the invert. A rule of only these fields has no rule-set file (`HasSet` false, nothing declared, no DNS twin). Changing them changes the config, so the engine restarts. `RouteTest` can't answer for them (it notes that). `TestMatchRuleMeansWhatTheSpecSays` checks the meaning with sing-box's own rule code.
- `Build` never depends on a list's entries (apart from that), so editing a list never restarts the engine. A change to the lists'
  structure, the tunnels or the DNS does, and `Reload` says so.
- sing-box reads an option's name without regard to case (Unicode simple folding) and takes the last of two spellings, so every key check goes through `canonicalKey` (never compare option keys exactly), an object with two keys of the same canonical name is refused at any depth, and other spellings of the keys the engine sets itself (`tag`, `system`) are refused. `TestDeniedOptionsAreRefusedInAnyCase` pins this.
- Tunnel options are untrusted: refuse `*_path` keys, `detour`, `bind_interface`, `routing_mark`, `protect_path`,
  `netns` and the other keys in `deniedKeys`, at any depth. The engine sets `tag`, `system` and `domain_resolver`
  itself. Importers are fail-closed: every directive is mapped, on a short ignorable list, or refused by name.
- A tunnel list whose tunnel isn't connected is never sent anywhere else: the endpoint refuses the connection.
- Lifecycle calls are serialized (`life` mutex); status is guarded by its own mutex and never held across a wait;
  events are best effort and never block or send on a closed channel. Run tests with `-race`.
- `links` importers refuse by name what the engine can't run (xhttp, mKCP, a reality link without its public key,
  hysteria2 `pinSHA256`, other flows) and never drop a security parameter; skip reasons and labels never repeat
  credentials. `TestImportedLinksStart` starts the real engine on every importer's output: add a fixture there
  for each new form, since `Validate` doesn't know sing-box's option schema.
- Never use `auth_retry: interact` for OpenVPN (it retries with empty credentials: account lockout).
- sing-box registers protocols by build tag: apps build with `core.RequiredTags`. Anything that starts the engine
  in a test needs the tags.
- `RuleSetText` (root package, because it uses sing-box's `common/srs`) turns a binary `.srs` rule-set into list text; what a list of entries can't say is counted as skipped, never guessed. The cheap packages stay free of sing-box.
- Every bug fix gets a table test; parsers get a fixture copied from real output. English only.

## Verify

```sh
gofmt -l . && go vet ./... && go test -race ./...
T=with_gvisor,with_quic,with_utls,with_wireguard,with_openvpn,with_openconnect
go vet -tags $T ./... && go test -race -tags $T ./...
SPLITROUTE_TEST_PROFILE=client.ovpn go test -race -tags $T -run EngineLive .   # live, needs a local server
```

CI also cross-compiles for linux, windows, android (cgo off) and ios.
