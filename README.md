# Service Port Map Audit

Find collisions in a declared listener manifest without probing or opening network sockets. CSV columns are `service,bind,port,protocol`; bind accepts an IPv4/IPv6 literal or `*`, and protocol is `tcp` or `udp`. Wildcard and family-specific unspecified addresses overlap same-family binds.

Header names are trimmed and case-insensitive. Duplicate names after normalization are rejected as ambiguous.
Diagnostics use physical source line numbers, including after quoted CSV fields that span multiple lines.

```csv
service,bind,port,protocol
web,0.0.0.0,8080,tcp
api,192.0.2.10,8080,tcp
```

```powershell
python service_port_map_audit.py listeners.csv
```

Requires Python 3.10+ and the standard library only. Output is JSON. Exit status is 0 when no conflicts are found, 1 when conflicts exist, and 2 for invalid input.

Run tests with `python -m unittest discover -s tests -v`.
