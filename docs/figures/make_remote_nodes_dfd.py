"""Network path of remote nodes through a cloud proxy and a VPN to an
orchestrator with only an internal address. Used in
docs/03-orchestrator-setup.md (section 10). Example names only.

Usage: python3 make_remote_nodes_dfd.py out.svg
Render: chrome --headless --window-size=1280,640 --force-device-scale-factor=3 \\
        --screenshot=Remote_Nodes_Network_Path.png out.svg"""
import sys

from editorial_style import Figure

DESC = ("Remote nodes through a proxy and a VPN: a remote node connects out to the proxy's DNS name "
        "(fleet-proxy.example.org, nginx stream on a public IP in any cloud), which relays bytes only, over a VPN "
        "to a gateway on your network and on to the orchestrator's internal IP on TCP 8770, 8772 and 8773; a local "
        "node connects to the internal IP directly. TLS runs end to end through the proxy, so the node checks the "
        "orchestrator's certificate and the orchestrator the node's client certificate. The orchestrator's firewall "
        "allows the proxy's tunnel address (/32) and the local node subnets.")

f = Figure(1280, 640, "Network path", "Remote nodes through a proxy and a VPN",
           "The proxy relays bytes only. TLS runs end to end, so the proxy never sees a key or a report.", DESC)

f.boundary(320, 196, 320, 200, "Cloud · any provider")
f.boundary(680, 196, 552, 336, "Your network")

f.box(48, 244, 224, 88, "Remote node", "anywhere with internet access;\nconnects to the proxy's DNS name",
      kind="external")
f.box(48, 420, 224, 88, "Local node", "on a fleet network; connects\nto the internal IP directly",
      kind="external")
f.box(352, 244, 256, 104, "Fleet proxy", "fleet-proxy.example.org\nnginx stream on a public IP;\nholds no fleet key",
      tag="relay only")
f.box(712, 244, 192, 88, "VPN gateway", "site-to-site VPN\nor WireGuard")
f.box(960, 264, 240, 232, "Orchestrator",
      "internal IP only\n8772 registration · 8773 poll\n8770 report\n\nagentic-fleet-firewall allows\nthe proxy's tunnel address /32\nand the local node subnets",
      tag="TCP 8770–8773")

f.arrow([(272, 288), (352, 288)])
f.label(312, 288, "TCP")
f.arrow([(608, 288), (712, 288)])
f.label(660, 288, "VPN tunnel")
f.arrow([(904, 288), (960, 288)])
f.arrow([(272, 464), (960, 464)])
f.label(616, 464, "TCP · no proxy")

# TLS end to end, through the proxy
f.arrow([(160, 244), (160, 164), (1160, 164), (1160, 264)], color="accent", dashed=True, both=True)
f.label(660, 164, "TLS end to end · mutual certificates", color="accent")

f.legend(48, 568, [("external", "Node"), ("process", "Hop or service"), ("boundary", "Network"),
                   ("line:ink", "Connection"), ("dash:accent", "TLS session")])

f.text(48, 600, "The orchestrator's certificate lists its internal IP and the proxy's DNS name (installer prompt "
       "\"Other names\"); remote nodes use that name, never the proxy's public IP.\nRemote nodes' own addresses "
       "never reach the orchestrator: its fleet networks hold the proxy's tunnel address (or the VPN gateway's, if it "
       "translates addresses) and the local node subnets.", "foot", anchor="start")

f.save(sys.argv[1])
