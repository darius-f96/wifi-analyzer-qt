# rdsos_wifi_analyzer

WiFi Analyzer + packet sniffer skeleton for Linux (Qt6 Widgets + libpcap).

## Build

```bash
cmake -S . -B build
cmake --build build -j
```

## Run

```bash
sudo ./build/rdsos_wifi_analyzer
```

Root is required for monitor mode and packet capture.

## Notes
- Uses `iw` to scan and switch interface modes.
- Packet parsing is manual (radiotap/802.11/IP/TCP) with simplified assumptions.
