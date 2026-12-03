# Networking concepts used in NetShield

**Port.** A number (1–65535) that tells the operating system which program should receive a piece of network data. An IP address finds the computer; the port finds the program. Web servers usually listen on 80/443, Windows file sharing on 445.

**TCP vs UDP.** TCP sets up a connection first (SYN, SYN-ACK, ACK) and guarantees ordered delivery. UDP just sends datagrams with no connection. A firewall rule for "port 53" means different things for TCP and UDP, which is why NetShield makes you choose a protocol when you give a port.

**Inbound vs outbound.** Inbound traffic arrives at your PC (someone connects to a service you run). Outbound traffic leaves it (your browser connects to a server). By default Windows blocks unsolicited inbound traffic and allows outbound.

**Which port does a rule match?** For an *inbound* rule the port that matters is the **local** one (the service on your PC). For an *outbound* rule it is the **remote** one (the service you connect to). NetShield maps the single "Port" field to `LocalPorts` for inbound and `RemotePorts` for outbound.

**How Windows evaluates rules.** For each packet Windows Filtering Platform checks enabled rules whose profile, direction, protocol, addresses, ports and application all match. An explicit Block rule takes precedence over Allow rules, so a NetShield block works even if another rule allows the traffic. If nothing matches, the profile default applies.

**CIDR.** `10.0.0.0/8` means "the first 8 bits are fixed": every address from 10.0.0.0 to 10.255.255.255. `/32` (IPv4) or `/128` (IPv6) is a single address.

**Connection states.** `Listen` = a program waits for connections. `Established` = data can flow. `TimeWait`, `CloseWait`, `FinWait*` = the connection is closing.

**Why monitoring ≠ blocking.** Reading the connection table or interface counters is passive. Only a firewall (here: Windows Defender Firewall) can drop packets. NetShield is the control panel; Windows does the filtering.

**Rule persistence.** Rules live in Windows' policy store, not in NetShield. They stay active after the app closes, after reboot, and can be seen in `wf.msc` under the group "NetShield".
