# 0008: An internal network for the Windows machines

**State: approved by the owner on 2026-12-25.** The server was built the same day in 30.5 minutes. No administrator prompt appeared, and the laptop's adapters, addresses, routes and firewall state are identical to before. Validation steps 1, 3 and 4 passed that day, step 2 on 2026-12-26.

**Context:** the Windows lab needs its own network. The earlier plan was a second host-only adapter, which changes the laptop and needs an administrator. VirtualBox's internal network connects machines with each other only.

| Need | Second host-only adapter | Internal network |
| --- | --- | --- |
| Change to the laptop | New Windows network card, administrator prompt | **None expected.** VirtualBox creates it when a machine uses it ([manual](https://docs.oracle.com/en/virtualization/virtualbox/7.2/user/networkingdetails.html)) |
| Windows machines cannot reach the laptop | Only through firewall rules | **By design**, in both directions |
| Other VMs stay out | Offered to every VM in a menu | Another VM must be given its exact name. `tools/preflight.py` already finds that |
| Wazuh receives events | Yes | Yes, when the server gets a third adapter on it |
| Claude manages the Windows machines | Over the network | Not over the network. Setup disc and serial line, both proven by the freeze test |

**Proposed choice:** the internal network. The requirements say "host-only network", so using a stricter kind for Windows needs the owner's yes. The server and the Ubuntu endpoint keep the host-only network for management.

## Exact changes, all inside new lab machines

| Machine | Adapters | Address | May do |
| --- | --- | --- | --- |
| New server copy, beside `hybrid-soc-wazuh-r3` | 1: NAT, unplugged. 2: host-only, as today. 3: internal `hybrid-soc-win` | 192.168.57.50 | Accept port 1517 from .10 and .20. Forwarding off |
| Domain controller | 1: internal `hybrid-soc-win`. 2: NAT, unplugged after setup | 192.168.57.10 | Reach the server on 1517. Serve the member |
| Member server | Same | 192.168.57.20 | Reach the server on 1517, and the domain controller |

```text
--nic3 intnet --intnet3 hybrid-soc-win --nic-promisc3 deny --cable-connected3 on     (server)
--nic1 intnet --intnet1 hybrid-soc-win --nic-promisc1 deny                           (each Windows machine)
--nic2 nat --nat-localhostreachable2 off --cable-connected2 off                      (each Windows machine, after setup)
```

- **Addresses:** 192.168.57.0/24 is unused on this laptop, and no DHCP server is added.
- **Impact:** new disk use of at most 160 GB: two Windows disks of 40 and one server disk of 80. The lab uses 59 GB today, so it stays below the approved 260. The laptop's settings and the existing machines stay the same. Building the server takes about 32 minutes.
- **Internet during setup:** Windows must activate within 10 days. Its NAT cable is connected for that, then unplugged. **Since 2026-12-26** `lab/windows_activate.py` does this: Windows' own firewall allows only names and the web and blocks every private address before the cable is connected, updates are blocked, and the adapter is removed afterwards.
- **Memory:** 17.9 GB was free on 2026-12-25. The server with one Windows machine needs up to 16.7 GB and fits. The two Windows machines without the server need 11.7 GB and fit. All three need 19.7 GB, so close about 2 GB of programs for that test only.

## Script changes this needed

`lab/provision.py` refuses any third adapter and any firewall rule outside its list. That is a safeguard, so it is not loosened: a new server role would require **exactly** adapter 3 on `hybrid-soc-win`, and exactly two more rules, port 1517 from .10 and from .20 on that adapter. Any other adapter or rule still fails. `make_seed.py` sets the second address, and tests cover each wrong variant. Without this, validation step 4 cannot pass.

## Validation, before any domain work

1. The laptop's adapters, addresses and routes are the same before and after.
2. From a Windows machine: the server answers on 1517 and on no other port. The laptop, the home router, the internet and the 192.168.56 network do not answer.
3. From the server: forwarding is off, and the firewall holds exactly the listed rules.
4. `preflight.py` finds no other machine on the network, then `verify lab` passes on the new server.

**If VirtualBox or Windows asks for administrator rights, stop.** The manual does not say it never will, and it has not been tried here.

**Rollback:** switch the new machines off and delete them. `hybrid-soc-wazuh-r3` was never changed, and the laptop has nothing to undo.

**Fallback:** the second host-only adapter. Its two commands, impact and rollback are in milestone-3.md (not in this copy).

**Weak points:** the server touches both networks, so a taken-over server could reach both. Its firewall blocks outgoing connections, but an attacker with full rights could remove that. Any VM whose settings name the network can join it, and preflight looks only when it runs.

## Built on 2026-12-26

`lab/windows_domain.py` built both Windows machines, stricter than planned: they have **no NAT adapter at all**. One is added only for activation.

- **From inside, before Windows closed its own firewall,** the laptop, the home router's usual addresses, the internet and the 192.168.56 network did not answer. So the network itself holds.
- **Windows' own firewall** allows the other Windows machine and port 1517 of the server, and blocks every other address. The blocks are needed: a domain controller switches its built-in file-sharing rules on again at every start.
- **No password leaves a machine.** The administrator passwords are random and not kept. The member joins with a one-time file that travels over the serial line and is not written to the laptop's disk.
- **Step 2 passed on 2026-12-26** from both machines, one at a time: of the server's ports 22, 443, 1517, 9200 and 55000 only 1517 answered, and nothing outside did ([evidence](../evidence/windows-events.json)).
- **Activated on 2026-12-26,** one machine at a time, online for 49 and 23 seconds in the runs that worked. The laptop's and the router's real addresses did not answer. In a failed attempt before, Edge's updater loaded 274 MB, so now only named programs may use the web ([evidence](../evidence/windows-activation.json)). Afterwards the domain and its isolation passed again.
- **Open:** any test with all three machines.
