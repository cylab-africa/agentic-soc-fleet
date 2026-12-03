"""Network path of remote nodes through a cloud proxy and a VPN to an
orchestrator with only an internal address. Used in
docs/03-orchestrator-setup.md (section 10). Example names only.

Usage: python3 make_remote_nodes_dfd.py out.svg
Render: chrome --headless --window-size=1300,650 --force-device-scale-factor=3 \\
        --screenshot=Remote_Nodes_Network_Path.png out.svg"""
import sys

from dfd_style import Figure

f = Figure(1300, 650, "Remote Nodes through a Proxy and a VPN (Network Path)")

f.boundary(300, 125, 340, 180, "Cloud (any provider)", 314, 145)
f.boundary(690, 125, 570, 410, "Your network", 704, 145)

# ---------------------------------------------------------------- entities and hops
f.entity(40, 168, 220, 80, "Remote node", "anywhere with internet access;\nconnects out to the proxy's\nDNS name")
f.entity(40, 440, 220, 80, "Local node", "on a fleet network; connects\nto the orchestrator's\ninternal IP")
f.process(330, 165, 280, 116, "", "Fleet proxy", "fleet-proxy.example.org:\nnginx stream on a public IP;\nrelays bytes only and holds\nno fleet key")
f.process(720, 165, 200, 116, "", "VPN gateway", "site-to-site VPN or\nWireGuard to the\ncloud network")
f.process(975, 225, 260, 210, "", "Orchestrator",
          "internal IP only; TCP 8772\nregistration, 8773 poll,\n8770 report\n\nagentic-fleet-firewall (ufw):\nallows the proxy's tunnel\naddress (/32) and the\nlocal node subnets")

# ---------------------------------------------------------------- connections
f.flow([(260, 205), (330, 205)], main=True)
f.t(280, 197, "TCP", 9.5)
f.flow([(610, 205), (720, 205)], main=True)
f.t(665, 184, "VPN\ntunnel", 9.5)
f.flow([(920, 205), (1105, 205), (1105, 225)], main=True)
f.t(1012, 197, "to the internal IP", 9.5)
f.flow([(260, 480), (1105, 480), (1105, 435)], main=True)
f.t(475, 472, "TCP to the internal IP (no proxy)", 9.5)

# TLS runs end to end, through the proxy
f.flow([(150, 168), (150, 100), (1210, 100), (1210, 225)], both=True, dashed=True)
f.t(680, 92, "TLS end to end, through the proxy: the node checks the orchestrator's certificate and the "
             "orchestrator the node's client certificate", 9.5)

f.legend(40, 290, w=220, items=("entity", "process", "boundary", "main", "model"),
         main_label="Connection", model_label="TLS session")

f.note(40, 555, 1220, 66, [
    "The orchestrator's certificate lists its internal IP and the proxy's DNS name (installer prompt \"Other names\"). "
    "Remote nodes use that DNS name, never the proxy's public IP.",
    "Fleet networks: the proxy's tunnel address as /32 (the VPN gateway's address if it translates addresses), plus "
    "the subnets of local nodes. Not the proxy's public IP:",
    "remote nodes' own addresses never reach the orchestrator.",
])

f.save(sys.argv[1])
