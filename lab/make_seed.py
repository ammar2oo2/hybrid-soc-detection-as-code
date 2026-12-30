"""Build the cloud-init seed ISO for the lab VM. No password is set; login is by lab-only SSH key."""
import io
from pathlib import Path

import pycdlib
import yaml

NAT_MAC = "08:00:27:5c:00:01"
LAB_MAC = "08:00:27:5c:00:02"
LAB_IP = "192.168.56.50/24"
ENDPOINT_NAT_MAC = "08:00:27:5c:00:03"
ENDPOINT_LAB_MAC = "08:00:27:5c:00:04"
ENDPOINT_IP = "192.168.56.51/24"
HOST_IP = "192.168.56.1"
# The Windows machines' own network inside VirtualBox (decision 0008). The laptop is not on it.
INSIDE = "hybrid-soc-win"
INSIDE_MAC = "08:00:27:5c:00:05"
INSIDE_IP = "192.168.57.50/24"


def build(pubkey: str, cpus: int, hostname: str = "soc-wazuh", lab_ip: str = LAB_IP, macs: tuple[str, str] = (NAT_MAC, LAB_MAC),
          inside: bool = False) -> dict[str, str]:
    if cpus < 2:
        raise ValueError("at least two CPUs are needed, because the last one is kept free (decision 0002)")
    user = {
        "hostname": hostname,
        "timezone": "Etc/UTC",
        "ssh_pwauth": False,
        "disable_root": True,
        "users": [{
            "name": "lab",
            "shell": "/bin/bash",
            "lock_passwd": True,
            "sudo": "ALL=(ALL) NOPASSWD:ALL",
            "ssh_authorized_keys": [pubkey],
        }],
        # VirtualBox bug 1003: a busy last CPU can freeze the VM, so Linux must not schedule work there.
        "write_files": [{"path": "/etc/default/grub.d/99-lab.cfg", "content": f'GRUB_CMDLINE_LINUX="isolcpus={cpus - 1}"\n'}],
        "runcmd": [
            ["update-grub"],
            ["ufw", "default", "deny", "incoming"],
            ["ufw", "allow", "from", HOST_IP, "to", "any", "port", "22", "proto", "tcp"],
            ["ufw", "--force", "enable"],
        ],
    }
    net = {
        "version": 2,
        "ethernets": {
            "nat": {"match": {"macaddress": macs[0]}, "set-name": "nat0", "dhcp4": True, "optional": True},
            "lab": {"match": {"macaddress": macs[1]}, "set-name": "lab0", "addresses": [lab_ip], "optional": True},
        },
    }
    if inside:
        net["ethernets"]["win"] = {"match": {"macaddress": INSIDE_MAC}, "set-name": "win0", "addresses": [INSIDE_IP], "optional": True}
    return {
        "user-data": "#cloud-config\n" + yaml.safe_dump(user, sort_keys=False, width=4096),
        "meta-data": f"instance-id: {hostname}-01\nlocal-hostname: {hostname}\n",
        "network-config": yaml.safe_dump(net, sort_keys=False),
    }


def write_iso(files: dict[str, str], out: Path) -> None:
    iso = pycdlib.PyCdlib()
    iso.new(joliet=3, rock_ridge="1.09", vol_ident="cidata")
    for i, (name, text) in enumerate(files.items()):
        data = text.encode()
        iso.add_fp(io.BytesIO(data), len(data), f"/F{i}.;1", rr_name=name, joliet_path=f"/{name}")
    iso.write(str(out))
    iso.close()
