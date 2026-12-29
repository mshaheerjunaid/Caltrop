#!/usr/bin/env python3
"""Creates the field campaign's servers through the Hetzner Cloud API and
writes their IDs and addresses to servers.json in the current folder. The
API token comes from HCLOUD_TOKEN or a file named hcloud.token in the
current folder, which never belongs in the repository. Servers that already
exist are reused, so a second run only fills gaps."""
import json
import os
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
TOKEN = os.environ.get("HCLOUD_TOKEN") or open("hcloud.token").read().strip()
API = "https://api.hetzner.cloud/v1"
ANY = ["0.0.0.0/0", "::/0"]


def call(method, path, body=None):
    req = urllib.request.Request(API + path, method=method,
        data=None if body is None else json.dumps(body).encode(),
        headers={"Authorization": "Bearer " + TOKEN, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        sys.exit(f"{method} {path} failed: {e.code} {e.read().decode()[:400]}")


def one(kind, name):
    found = call("GET", f"/{kind}?name={name}")[kind]
    return found[0] if found else None


def rule(protocol, port=None):
    r = {"direction": "in", "protocol": protocol, "source_ips": ANY}
    if port:
        r["port"] = port
    return r


field_fw = one("firewalls", "caltrop-field")
call("POST", f"/firewalls/{field_fw['id']}/actions/set_rules", {"rules": [
    rule("tcp", "22"), rule("icmp"), rule("udp", "4433-4435"), rule("udp", "4443-4445")]})
vantage_fw = one("firewalls", "caltrop-vantage") or call("POST", "/firewalls", {
    "name": "caltrop-vantage", "rules": [rule("tcp", "22"), rule("icmp")]})["firewall"]
key = one("ssh_keys", "msbj-caltrop-field")
image = "ubuntu-26.04"
call("GET", f"/images?name={image}&architecture=x86")["images"] or sys.exit(f"No image {image}.")
user_data = open(os.path.join(HERE, "user-data.yaml")).read()

plan = {
    "helsinki": ("caltrop-vantage-hel1", "cx23", "hel1", vantage_fw),
    "ashburn": ("caltrop-vantage-ash", "cpx11", "ash", vantage_fw),
    "singapore": ("caltrop-vantage-sin", "cpx12", "sin", vantage_fw),
    "dedicated": ("caltrop-field-nbg1-dedicated", "ccx13", "nbg1", field_fw),
}
servers = {}
nbg = one("servers", "caltrop-field-nbg1")
servers["nuremberg"] = {"id": nbg["id"], "ip": nbg["public_net"]["ipv4"]["ip"]}
for role, (name, kind, loc, fw) in plan.items():
    s = one("servers", name)
    if not s:
        s = call("POST", "/servers", {
            "name": name, "server_type": kind, "location": loc, "image": image,
            "ssh_keys": [key["id"]], "firewalls": [{"firewall": fw["id"]}],
            "user_data": user_data, "labels": {"project": "caltrop", "role": role},
            "public_net": {"enable_ipv4": True, "enable_ipv6": True}})["server"]
        print(f"Created {name} ({kind} in {loc}).")
    servers[role] = {"id": s["id"], "ip": s["public_net"]["ipv4"]["ip"], "name": name, "type": kind}

for _ in range(60):
    states = {r: call("GET", f"/servers/{v['id']}")["server"]["status"] for r, v in servers.items()}
    if all(st == "running" for st in states.values()):
        break
    time.sleep(5)
print("States:", states)
with open("servers.json", "w") as f:
    json.dump(servers, f, indent=2)
print(json.dumps(servers, indent=2))
