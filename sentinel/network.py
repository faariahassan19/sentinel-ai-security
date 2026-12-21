"""A segmented network and its firewall policy: first matching rule wins, default deny."""
ZONES = ["Internet", "DMZ", "Internal users", "Database", "Management"]
SERVICES = {"HTTPS (443)": 443, "HTTP (80)": 80, "SMTP (25)": 25, "DNS (53)": 53,
            "SSH (22)": 22, "PostgreSQL (5432)": 5432, "RDP (3389)": 3389}
ANY = None
# (source, destination, ports, action, reason)
RULES = [
    ("Internet", "DMZ", {443, 80}, "ALLOW", "Public website, inspected by the web firewall"),
    ("Internet", "DMZ", {25}, "ALLOW", "Incoming mail, inspected by the phishing filter"),
    ("Internet", ANY, ANY, "DENY", "Outsiders reach the DMZ only"),
    ("DMZ", "Database", {5432}, "ALLOW", "The web app may query its database"),
    ("DMZ", ANY, ANY, "DENY", "A hacked web server cannot move further in"),
    ("Internal users", "DMZ", {443, 80, 25, 53}, "ALLOW", "Staff use web, mail and DNS through the DMZ"),
    ("Management", "DMZ", {22}, "ALLOW", "Admins use SSH from the management zone only"),
    ("Management", "Internal users", {22, 3389}, "ALLOW", "Admin support access"),
    ("Management", "Database", {22, 5432}, "ALLOW", "Database administration"),
]


def check(src, dst, port):
    """Return (action, rule number, reason)."""
    if src == dst:
        return "ALLOW", 0, "Same zone, so the traffic never crosses the firewall"
    for i, (s, d, ports, action, why) in enumerate(RULES, 1):
        if s == src and d in (ANY, dst) and (ports is ANY or port in ports):
            return action, i, why
    return "DENY", len(RULES) + 1, "Default deny: nothing allows this"
