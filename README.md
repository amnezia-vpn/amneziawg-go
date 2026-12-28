# Go Implementation of AmneziaWG

AmneziaWG is a contemporary version of the WireGuard protocol. It's a fork of WireGuard-Go and offers protection against detection by Deep Packet Inspection (DPI) systems. At the same time, it retains the simplified architecture and high performance of the original.

The precursor, WireGuard, is known for its efficiency but had issues with detection due to its distinctive packet signatures.
AmneziaWG addresses this problem by employing advanced obfuscation methods, allowing its traffic to blend seamlessly with regular internet traffic.
As a result, AmneziaWG maintains high performance while adding an extra layer of stealth, making it a superb choice for those seeking a fast and discreet VPN connection.

## Usage

Simply run:

```
$ amneziawg-go wg0
```

This will create an interface and fork into the background. To remove the interface, use the usual `ip link del wg0`, or if your system does not support removing interfaces directly, you may instead remove the control socket via `rm -f /var/run/amneziawg/wg0.sock`, which will result in amneziawg-go shutting down.

To run amneziawg-go without forking to the background, pass `-f` or `--foreground`:

```
$ amneziawg-go -f wg0
```

To bind the IPv4 UDP listener to a specific local address, pass `--bind-ipv4 ADDRESS`
before the interface name:

```
$ amneziawg-go --bind-ipv4 192.0.2.1 wg0
```

The address must be a concrete unicast IPv4 literal available locally. The socket
retains exclusive ownership of that address and port, leaving other IPv4 addresses
on the same port available to other applications. The address is preserved when the
process forks into the background and when the listen port is changed. When
available, IPv6 keeps its default wildcard listener. On IPv4-only hosts, the
daemon reports the bound IPv4 port through the UAPI. Without this option, IPv4
also uses the wildcard listener.

When an interface is running, you may use [`amneziawg-tools `](https://github.com/amnezia-vpn/amneziawg-tools) to configure it, as well as the usual `ip(8)` and `ifconfig(8)` commands.

To run with more logging you may set the environment variable `LOG_LEVEL=debug`.

## Platforms

### Linux

This will run on Linux; you should run amnezia-wg instead of using default linux kernel module.

### macOS

This runs on macOS using the utun driver. It does not yet support sticky sockets, and won't support fwmarks because of Darwin limitations. Since the utun driver cannot have arbitrary interface names, you must either use `utun[0-9]+` for an explicit interface name or `utun` to have the kernel select one for you. If you choose `utun` as the interface name, and the environment variable `WG_TUN_NAME_FILE` is defined, then the actual name of the interface chosen by the kernel is written to the file specified by that variable.
This runs on MacOS, you should use it from [amneziawg-apple](https://github.com/amnezia-vpn/amneziawg-apple)

### Windows

This runs on Windows, you should use it from [amneziawg-windows](https://github.com/amnezia-vpn/amneziawg-windows), which uses this as a module.


## Building

This requires an installation of the latest version of [Go](https://go.dev/).

```
$ git clone https://github.com/amnezia-vpn/amneziawg-go
$ cd amneziawg-go
$ make
```

## Configuration

### Data types and definitions

`client-side` means the param is not required to be the same on both server and client, while  
`server-side` means this is mandatory the values are the same on server and on client  

`range,x`, where x is the underlying type of left and right
* Format: "a-b", or "a", or "(off)"
* Example: PersistentKeepalive = 22-30

> [!NOTE]
> If there is no value specified (for any param), AWG treats it as 0

### Random trailers [AWG 3.1+]

Appends a random amount of bytes to the end of each packet. For handshake packets the trailer is random data placed after the message, so the receiving side must have `RandomTrailers` enabled to accept it: set it on both sides. For transport packets the trailer is zeroes inside the encrypted payload.

```
[Device]
+ RandomTrailers: bool - server-side # enables random trailers on packets
```

> [!TIP]
> Because packet sizes become random, use the same values for `S1`-`S4` to reduce the risk of misdetecting the packet type.

> [!NOTE]
> If `ContentPaddingAddition` is set, it takes priority for transport packets: random trailers are then added only to handshake packets.

### Disable cookies [AWG 3.1+]

Prohibits the interface from sending cookie replies. WireGuard's cookie reply behavior can be used as an additional fingerprint during active probing.

```
[Device]
+ DisableCookies: bool - client-side # disables cookie replies and the under-load protection
```

> [!WARNING]
> With `DisableCookies` on, the node skips the whole under-load logic (MAC2 check, cookie replies and handshake rate limiting). This makes it less recognizable to active probing, but also removes protection against handshake flooding.

### Header protection [AWG 3+]

Header protection is the mechanism of protecting low-entropy values of packets' headers. The idea is to apply fast encryption to the specific fields which WireGuard does use for authentication and its own encryption. The cipher uses `S1-S4` crypto padding as nonce for each incoming packet.

```
[Device]
+ HeaderProtectionKey: key,string - server-side # the key to be used in header protection
```

> [!TIP]
> Use `awg genkey` to generate header protection key

> [!IMPORTANT]
> Header protection requires `S1-S4` value to be 12 at least

### Content padding [AWG 3+]

```
[Device]
+ ContentPaddingAddition: uint32,range - client-side # the range to be used as a custom padding
```

> [!TIP]
> It's important to specify content padding on both sides. However, this is not strictly required and could be omitted.

### Timings [AWG 3+]

This param could be used to customize default Wireguard's timings

```
[Device]
+ RekeyAfterTime       = "uint32,range - client-side - seconds" # time, after which client tries to handshake
+ RekeyTimeout         = "uint32,range - client-side - seconds" # timeout, after which handshake is repeated
+ RejectAfterTime      = "uint32,range - client-side - seconds" # time, after which client forces handshake, and declines all incoming data
+ KeepaliveTimeout     = "uint32,range - client-side - seconds" # time from last data sending, after which keepalive is sent
+ MaxHandshakeAttempts = "uint32,range - client-side - amount"  # maximum attempts of handshake repetition

[Peer]
M PersistentKeepalive  = "uint32,range - client-side - seconds" # interval of persistent keepalive
```

### Junk packets

The amount of junk packets specified in `Jc` with a random size between `Jmin` and `Jmax` would be generated and sent prior every handshake

- `Jc: int`, recommended range is 4-12
- `Jmin: int` <= `Jmax:int`

> [!TIP]
> Junk packets do not carry any actual data, so there is no need to specify it on both sides. General recommendation is to use it on the client side only

> [!IMPORTANT]
> If Jmax >= system MTU (not the one specified in AWG), then the system can fracture this packet into fragments, which looks suspicious from the censor side

### Message paddings

- `S1: int` - padding of handshake initial message
- `S2: int` - padding of handshake response message
- `S3: int` - padding of handshake cookie message
- `S4: int` - padding of transport messages

### Message headers

Every message in wireguard has `uint32` type at the beginning of the packet. This field could be controlled by specifying the params below:

- `H1: string` - header range of handshake initial message
- `H2: string` - header range of handshake response message
- `H3: string` - header range of handshake cookie message
- `H4: string` - header range of transport message

Values could be specified as:
- range: `x-y`, x <= y; e.g. `123-456`
- single value `1234`

### Custom signature packets

These packets are being send prior to every handshake, in the same way as Junk packets do. The sending order is `I1`, `I2`, `I3`, `I4`, `I5`. If there is no value specified, the packet is skipped.

- `I1: string`
- `I2: string`
- `I3: string`
- `I4: string`
- `I5: string`

Value is a sequence of tags specified below:
- `<b 0x[seq]>` - static bytes tag. Dumps `[seq]` as-is to the packet. `[seq]` is hex-encoded sequence which represents bytes sequence (2 hex numbers per byte) and is always even-sized
- `<r [size]>` - random bytes tag. Dumps `[size]` amount of randomly-generated bytes to the packet
- `<rd [size]>` - random digits tag. Dumps `[size]` amount of randomly-generated bytes from `[0-9]` set to the packet
- `<rc [size]>` - random chars tag. Dumps `[size]` amount of randomly-generated bytes from `[a-zA-Z] set to the packet
- `<t>` - timestamp tag. Dumps 4-bytes long current system time in UNIX format

> [!TIP]
> Custom signature packets does not carry any actual data, so there is no need to specify it on both sides. General recommendation is to use it on the client side only

> [!IMPORTANT]
> If the final size of any packet exceeds system MTU, it would be fractured into fragments, which looks suspicious
