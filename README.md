# Java DPI Engine (Deep Packet Inspection)

A multi-threaded Deep Packet Inspection (DPI) engine implemented in pure Java (no external dependencies). It reads raw network traffic from `.pcap` files, parses Ethernet/IPv4/TCP/UDP headers, extracts TLS SNI, HTTP `Host`, and DNS queries, enforces IP/App/Domain/Port blocking rules, and writes forwarded packets to an output `.pcap` file.

## Architecture

```text
PCAP Reader ──▶ Load Balancers (LB0..LBn) ──▶ Fast Path Processors (FP0..FPm) ──▶ Output Writer
                  (5-tuple hash)                (DPI, SNI, Rules, Tracking)        (output .pcap)
```

- **PCAP Reader (`PcapReader`)**: Reads global and packet headers from little-endian or big-endian `.pcap` files.
- **Load Balancers (`LoadBalancer`)**: Distribute packets across Fast Path worker pools using consistent 5-tuple hashing so bidirectional/flow packets stay on the same processor.
- **Fast Path Processors (`FastPathProcessor`)**: Perform protocol parsing, TLS ClientHello SNI / HTTP `Host` / DNS query extraction, flow tracking (`ConnectionTracker`), and rule matching (`RuleManager`).
- **Output Writer (`PcapWriter`)**: Writes non-blocked packets to the destination `.pcap` file.

## Project Structure

```text
Deep_Packet_Inspection-/
├── README.md
└── src/com/dpi/
    ├── AppType.java             # Application classification & SNI mapping
    ├── Connection.java          # Per-flow state & counters
    ├── ConnectionState.java     # Flow lifecycle states
    ├── ConnectionTracker.java   # Thread-safe flow table
    ├── DPIEngine.java           # Main orchestrator & report generator
    ├── DPIStats.java            # Atomic packet/byte/app statistics
    ├── FastPathProcessor.java   # Worker thread for DPI & rule enforcement
    ├── FiveTuple.java           # 5-tuple flow key & IPv4 helpers
    ├── LoadBalancer.java        # 5-tuple hash load balancer thread
    ├── Main.java                # CLI entry point
    ├── PacketAction.java        # FORWARD / DROP / INSPECT / LOG_ONLY
    ├── PacketJob.java           # Packet job passed between pipeline stages
    ├── PacketParser.java        # Ethernet, IPv4, TCP, UDP parser
    ├── ParsedPacket.java        # Parsed header metadata
    ├── PcapReader.java          # PCAP file reader
    ├── PcapWriter.java          # PCAP file writer
    ├── RuleManager.java         # IP, App, Domain (wildcard), and Port rules
    └── SniExtractor.java        # TLS SNI, HTTP Host, and DNS extractor
```

## Requirements

- **Java JDK 17 or higher** (tested on OpenJDK 27)

## How to Compile

From the repository root:

```sh
mkdir -p out
javac -d out src/com/dpi/*.java
```

## How to Run

```sh
java -cp out com.dpi.Main <input.pcap> <output.pcap> [options]
```

### Options

| Option | Description |
| :--- | :--- |
| `--block-ip <ip>` | Block packets from a source IPv4 address (e.g., `192.168.1.50`) |
| `--block-app <app>` | Block an application (e.g., `YouTube`, `Facebook`, `TikTok`, `Netflix`) |
| `--block-domain <dom>` | Block a domain; supports wildcards (e.g., `*.facebook.com`) |
| `--rules <file>` | Load blocking rules from a file |
| `--lbs <n>` | Number of Load Balancer threads (default: `2`) |
| `--fps <n>` | Fast Path threads per Load Balancer (default: `2`) |
| `--verbose` | Print dropped packet details |

### Examples

Basic run on a `.pcap` file:

```sh
java -cp out com.dpi.Main input.pcap out/filtered.pcap
```

Block YouTube traffic with verbose logging:

```sh
java -cp out com.dpi.Main input.pcap out/filtered.pcap --block-app YouTube --verbose
```

Block an IP and a wildcard domain:

```sh
java -cp out com.dpi.Main input.pcap out/filtered.pcap --block-ip 192.168.1.50 --block-domain *.tiktok.com
```
