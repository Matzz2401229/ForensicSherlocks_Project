# PortWatchman quick start (fresh Ubuntu VM)

This sets up PortWatchman and tests USB allow/block, the screen-lock response and
VM-file protection. For everything else, see the [user manual](docs/USER-MANUAL.md).

The guide has two parts:

| Part | What you do | When |
|---|---|---|
| [A. Setup and configuration](#part-a-setup-and-configuration) | Install, build, identify your USB, generate the configuration, install the background service | Once per VM, or again after changing the USB or the files to protect |
| [B. Functionality tests](#part-b-functionality-tests) | Arm the background service with each test profile and check each behaviour | Each dry run, and before recording |

**You need**

- An Ubuntu 24.04 desktop VM under VMware, with internet access
- A USB flash drive that can be passed through to the VM
- A VM snapshot taken before you start (recommended)

Run every command in a terminal **inside the Ubuntu VM**, from the repository
folder. Stop at the first step that does not show the expected result.

---

## Part A. Setup and configuration

Nothing in Part A blocks USB devices or protects files yet.

### A1. Install

```bash
sudo apt update
sudo apt install -y git python3 bpftrace usbutils udisks2 clang llvm \
  linux-tools-common build-essential pkg-config libbpf-dev libelf-dev libjson-c-dev
sudo apt install -y "linux-tools-$(uname -r)"

git clone https://github.com/Matzz2401229/ForensicSherlocks_Project.git portwatchman
cd portwatchman
mkdir -p logs
```

If you were given the code another way, open a terminal in its top folder instead.
**All later commands run from that folder.**

### A2. Turn on BPF-LSM

```bash
sudo cat /sys/kernel/security/lsm
```

If the list already contains `bpf`, go to A3. Otherwise add it and reboot:

```bash
LSMS="$(sudo cat /sys/kernel/security/lsm),bpf"
echo "GRUB_CMDLINE_LINUX=\"\$GRUB_CMDLINE_LINUX lsm=$LSMS\"" |
  sudo tee /etc/default/grub.d/99-portwatchman-lsm.cfg
sudo update-grub
sudo reboot
```

After the reboot, run `cd portwatchman`, then the `cat` command again. The list
must now contain `bpf`.

### A3. Build and check

```bash
bash src/enforcement/bpf/build.sh
sudo src/enforcement/bpf/build/lsm_controller --check
sudo python3 src/monitor/usb_monitor.py --check
```

**Expect:** `Built: ...lsm_controller`, then `lsm_preflight_passed`, then a
`monitor_preflight` record with `"status": "passed"`. The build may print a few
warnings from the generated `vmlinux.h` kernel header; they are harmless.

Then run the automated tests. The second command loads the file guard into the
kernel and tests it on disposable files only:

```bash
python3 -m unittest discover -s tests -p 'test_*.py'
sudo python3 tests/enforcement/test_bpf_lsm.py --local
```

**Expect:** the unit tests end with `OK`, and the guard tests print a series of
`PASS:` lines ending with `All BPF-LSM acceptance checks passed`. Do not continue
if either fails.

### A4. Identify your USB drive

This step sets up the approved USB, the device PortWatchman will allow.

> **Skipping A4 (not recommended).** You can leave it out and add
> `--no-allowed-device` to the A5 command. Every USB is then unapproved and blocked,
> no allow profile is created, and test B1 cannot run, so you cannot show that an
> approved device still works. To add an approved USB later, do A4 and run A5 again
> without `--no-allowed-device`.

Plug in the drive and connect it to the VM (**VM > Removable Devices**). Then:

```bash
python3 src/policy/device_policy.py list
```

Find your flash drive in the output and note its `usb_id` (it looks like `3-2`).
Do not pick a mouse, keyboard or hub.

```bash
USB_ID='REPLACE_WITH_YOUR_USB_ID'
python3 src/policy/device_policy.py inspect "$USB_ID" > logs/quick-device.json
cat logs/quick-device.json
```

Check that the record describes your drive.

### A5. Generate the configuration

```bash
python3 scripts/quickstart_config.py
```

This reads the drive saved in A4, creates the demo files and everything under
`logs/`, then prints the drive, the managed USB buses and the files it will protect.

**Choose your files.** Two lists can be set, and a file can be on both:

| Option | List | Effect |
|---|---|---|
| `--protect FILE` | Protected files | Nobody can open, change or delete them while PortWatchman runs, not even root |
| `--destroy PATH` | Destroyed on trigger | When an unapproved USB is connected, the response locks the screen, overwrites and deletes them, then powers off (test B5) |

The tests in Part B use two evidence files in `~/Desktop/evidence`: a text file and
a password-protected zip. To create stand-ins if you do not have your own:

```bash
mkdir -p ~/Desktop/evidence
echo "Fake evidence for the PortWatchman demo" > ~/Desktop/evidence/FakeEvidence.txt
(cd ~/Desktop/evidence && python3 -m zipfile -c PW_Evidence.zip FakeEvidence.txt)
```

The stand-in zip has no password; a password-protected one behaves the same.
Protect both files and destroy them if an unapproved USB appears:

```bash
python3 scripts/quickstart_config.py \
  --protect ~/Desktop/evidence/FakeEvidence.txt --protect ~/Desktop/evidence/PW_Evidence.zip \
  --destroy ~/Desktop/evidence/FakeEvidence.txt --destroy ~/Desktop/evidence/PW_Evidence.zip
```

Each file must already exist. The lists are saved in `logs/quick-files.json`, and
each run adds to them, so you can also add files one run at a time. Run A5 only
while PortWatchman is disarmed: it rewrites the demo files, which the file guard
protects. To change the lists later:

| To | Run with |
|---|---|
| Remove a protected file | `--unprotect FILE` |
| Remove a file to destroy | `--undestroy PATH` |
| Start both lists again | `--reset` |
| See the current lists | `cat logs/quick-files.json` |

The response stage is the only process that may pass the file guard, so it can
destroy protected files while everything else is still denied.

**Managed buses.** By default every USB bus is managed (`"managed_buses": "auto"`),
so a device plugged into any port is blocked. Add `--single-bus` to manage only the
bus your drive is on now. Bus numbers can change after a reboot, and devices on
other buses are then not blocked at all, so use it only for a narrow test.

Devices that are already connected when PortWatchman starts keep their access. A
device that connects later is treated as new, including a VMware virtual mouse or
hub that reconnects after the VM is suspended. Avoid suspending the VM while
PortWatchman is running.

The generated files:

| File | Contains |
|---|---|
| `logs/quick-allow.json` | Allowlist with your drive |
| `logs/quick-block.json` | Empty allowlist |
| `logs/quick-enforcement.json` | Managed buses and the saved-state file |
| `logs/quick-responses.json` | Response plan: lock the screen |
| `logs/quick-lsm.json` | VM files to protect |
| `logs/quick-files.json` | Your protect and destroy lists, kept between runs |
| `logs/quick-service-allow.json` | Service profile using the allowlist with your drive |
| `logs/quick-service-block.json` | Service profile using the empty allowlist |
| `logs/quick-responses-destroy.json` | Response plan for B5: lock, destroy, power off (only with `--destroy`) |
| `logs/quick-service-lock.json` | Service profile for B3: empty allowlist, screen lock applied |
| `logs/quick-service-destroy.json` | Service profile for B5: empty allowlist, lock, destroy and power off applied (only with `--destroy`) |
| `logs/quick-service-deploy.json` | Profile for the background service (A7): your USB allowed, responses applied |

These files stay as they are until you edit them or run A5 again.

### A6. Check the profiles

```bash
sudo python3 src/daemon/portwatchman.py --config logs/quick-service-allow.json check
sudo python3 src/daemon/portwatchman.py --config logs/quick-service-block.json check
sudo python3 src/daemon/portwatchman.py --config logs/quick-service-destroy.json check
```

Skip the third command if you did not use `--destroy`.

**Expect:** `service_preflight_passed` for each profile.

| Profile | Your USB is | Used to show |
|---|---|---|
| `quick-service-allow.json` | On the allowlist | An approved device |
| `quick-service-block.json` | Not on the allowlist | An unapproved device |
| `quick-service-destroy.json` | Not on the allowlist | The full lock, destroy and power-off response |

One drive is enough for all of these tests. If you used `--no-allowed-device`,
skip the first `check` command; there is no allow profile.

### A7. Install the background service (not armed yet)

For real use, PortWatchman runs as a background (systemd) service. It has no
terminal or window, keeps running when a terminal is closed or the user logs out,
and can start again at every boot. Install it with the profile made for that:

```bash
sudo python3 scripts/install_service.py --config logs/quick-service-deploy.json
sudo python3 /opt/portwatchman/src/daemon/portwatchman.py --config /etc/portwatchman/service.json check
```

**Expect:** a `service_installed` record, then `service_preflight_passed`.

Installing copies the code to `/opt/portwatchman` and the configuration to
`/etc/portwatchman`; it does **not** start the service. The installed profile allows
your USB from A4, protects the files from A5 and **applies** the response plan:
once armed, an unapproved USB locks the screen and, if you used
`--destroy`, destroys those files and powers off. Later changes to `logs/` do not
change the installed copy until it is installed again; Part B switches between
the test profiles with `--replace-config`.

Now unmount the drive (use the eject icon in Files), then disconnect it from the
VM. **Keep it disconnected until a test says to connect it.** This is a good point
for a VM snapshot to return to before Part B.

---

## Part B. Functionality tests

Every test uses the background service installed in A7, the way PortWatchman is
meant to run. **Each test stands on its own:** start any of them straight after A7
(or from a VM snapshot taken there), in any order. The commands use the example
files from A5, `~/Desktop/evidence/FakeEvidence.txt` and
`~/Desktop/evidence/PW_Evidence.zip`; replace them if you chose other files.

**Two terminals.** Open both inside `portwatchman`. Terminal A shows the service's
events with `follow` (one short line per important event, from the moment it
starts); Terminal B runs the test commands.

| Test | Shows | Profile | Arm with | USB needed |
|---|---|---|---|---|
| [B1](#b1-approved-usb-and-file-protection) | An approved USB is allowed; protected files are denied, even to root | `quick-service-deploy.json` | `start` | Your approved USB |
| [B2](#b2-unapproved-usb-preview) | An unapproved USB is blocked; the response is previewed only | `quick-service-block.json` | `start` | Any USB drive |
| [B3](#b3-real-screen-lock-response) | The screen-lock response runs for real | `quick-service-lock.json` | `start` | Any USB drive |
| [B4](#b4-the-service-persists) | The armed service keeps blocking and guarding after closing the terminal, logging out, shutting down and restarting | `quick-service-deploy.json` | `enable --now` | Your approved USB |
| [B5](#b5-full-response-lock-destroy-and-power-off) | An unapproved USB locks the screen, destroys the chosen files (even protected ones) and powers off | `quick-service-destroy.json` | `start` | Any USB drive |
| [B6](#b6-usb-connected-during-boot-known-limitation) | A USB connected while the VM starts is not re-checked (known limitation) | `quick-service-deploy.json` | `enable --now` | A second USB that is not approved |

In B2, B3 and B5 every USB is unapproved, so your approved drive works as the
"unapproved" one. `start` arms until the next boot; `enable --now` arms now and at
every boot. Every test ends with `sudo systemctl disable --now portwatchman`, which
disarms in both cases.

**Before each test:** disconnect every USB from the VM. If the previous test ended
with a power-off (B5) and you did not run its restore command, run it now:
`sudo python3 /opt/portwatchman/src/daemon/portwatchman.py --config /etc/portwatchman/service.json restore`.

The file guard (step 6) and the responses (step 7) work in sequence. While
PortWatchman runs, the guard keeps the protected files closed to everyone. When an
unapproved USB is connected, the response stage, the one process the guard lets
through, can destroy them.

### B1. Approved USB and file protection

**Its responses are applied:** connect only your approved USB while it is armed.

**Terminal B:** disarm and install this test's profile.

```bash
sudo systemctl disable --now portwatchman
sudo python3 scripts/install_service.py --config logs/quick-service-deploy.json --replace-config
```

**Terminal A:** start `follow`.

```bash
sudo python3 /opt/portwatchman/src/daemon/portwatchman.py follow
```

**Terminal B:** arm.

```bash
sudo systemctl start portwatchman
```

**Expect** in Terminal A: `Protecting 3 VM file(s): ...`, `Armed usb1, ...`,
`Response stage may destroy protected files (exempt from the file guard)`, then
`Ready. Response plan: lock_session, delete, power (APPLIED)`.

**Terminal B:** read the files with no USB connected.

```bash
cat build/test-tmp/quickstart/control.txt
cat build/test-tmp/quickstart/restricted.txt
cat ~/Desktop/evidence/FakeEvidence.txt
sudo cat ~/Desktop/evidence/FakeEvidence.txt
sudo cat ~/Desktop/evidence/PW_Evidence.zip
sudo python3 src/enforcement/lsm_client.py STATUS
```

**Expect:** `control.txt` opens and every protected file shows `Permission denied`,
including with `sudo`. About a second later, Terminal A shows
`Blocked ... attempt(s) to open ...`, and the STATUS output lists the three
protected files with `denied_opens` above 0.

Try to delete one:

```bash
sudo rm ~/Desktop/evidence/FakeEvidence.txt
```

**Expect:** `Permission denied`, and Terminal A shows `Blocked 1 attempt to delete or
change .../FakeEvidence.txt`.

Now connect your approved USB to the VM.

```bash
lsblk -o NAME,TRAN,SIZE,FSTYPE,MOUNTPOINTS
sudo cat ~/Desktop/evidence/FakeEvidence.txt
```

**Expect:** Terminal A shows your drive as `ALLOWED by rule "trusted-usb"`, the drive
appears in `lsblk`, and the evidence file is still denied.

Unmount and disconnect the drive, then disarm:

```bash
sudo systemctl disable --now portwatchman
cat ~/Desktop/evidence/FakeEvidence.txt
```

**Expect:** Terminal A shows `VM file protection released`, `Restored USB defaults:
usb1=1, usb2=1, ...` and `Stopped cleanly`, and the file now opens. This is the
"without protection" comparison.

### B2. Unapproved USB (preview)

**Terminal B:** disarm and install this test's profile.

```bash
sudo systemctl disable --now portwatchman
sudo python3 scripts/install_service.py --config logs/quick-service-block.json --replace-config
```

**Terminal A:** start `follow`.

```bash
sudo python3 /opt/portwatchman/src/daemon/portwatchman.py follow
```

**Terminal B:** arm.

```bash
sudo systemctl start portwatchman
```

Wait for `Ready.` in Terminal A (it says `preview only`), then connect a USB drive.

```bash
lsblk -o NAME,TRAN,SIZE,FSTYPE,MOUNTPOINTS
```

**Expect:**

- Terminal A shows the drive as `BLOCKED (not on the allowlist)`
- Terminal A shows `Response lock_session: preview only, not applied` (the screen does **not** lock)
- The drive's storage does not appear in `lsblk`

Disconnect the drive and disarm:

```bash
sudo systemctl disable --now portwatchman
```

### B3. Real screen-lock response

**Terminal B:** disarm and install this test's profile.

```bash
sudo systemctl disable --now portwatchman
sudo python3 scripts/install_service.py --config logs/quick-service-lock.json --replace-config
```

**Terminal A:** start `follow`.

```bash
sudo python3 /opt/portwatchman/src/daemon/portwatchman.py follow
```

**Terminal B:** arm.

```bash
sudo systemctl start portwatchman
```

Wait for `Ready.` (it says `APPLIED`), then connect a USB drive.

**Expect:** Terminal A shows the drive as `BLOCKED (not on the allowlist)` and the
Ubuntu screen locks. Unlock it, and Terminal A shows `Response lock_session: done`.
No files are destroyed in this test.

Disconnect the drive and disarm:

```bash
sudo systemctl disable --now portwatchman
```

### B4. The service persists

This shows that once armed, PortWatchman stays armed without a terminal, across
logouts, shutdowns and restarts, until the owner disarms it: unapproved USB devices
stay blocked and the protected files stay denied. **Its responses are applied:**
connect only your approved USB while it is armed.

**Terminal B:** disarm and install this test's profile.

```bash
sudo systemctl disable --now portwatchman
sudo python3 scripts/install_service.py --config logs/quick-service-deploy.json --replace-config
```

**Terminal A:** start `follow`.

```bash
sudo python3 /opt/portwatchman/src/daemon/portwatchman.py follow
```

**Terminal B:** arm now and at every boot.

```bash
sudo systemctl enable --now portwatchman
```

**The persistence check.** Run these three commands now, and again after each step
below, in a terminal opened in `portwatchman`:

```bash
sudo python3 /opt/portwatchman/src/daemon/portwatchman.py status
sudo cat ~/Desktop/evidence/FakeEvidence.txt
cat /sys/bus/usb/devices/usb*/authorized_default
```

**Expect every time:**

- `status` shows `"running": true` and `"healthy": true`
- `sudo cat` shows `Permission denied`: the file guard still holds, even for root
- every `authorized_default` line is `0`: every USB bus still blocks new devices
  until PortWatchman checks them (when disarmed they read `1`)

Then run the check after each of these:

1. **Close the terminals.** Close both terminals and open a new one.
2. **Log out.** Log out of the Ubuntu desktop and log back in.
3. **Shut down and power on.** With every USB disconnected, shut down the VM
   (`sudo poweroff`, or **VM > Power > Power Off** to cut the power like pulling
   the plug), then power it on and log in.
4. **Restart.** With every USB disconnected, restart the VM (`sudo reboot`, or
   **VM > Power > Reset** for a forced restart) and log in.

After steps 3 and 4, also confirm that the service started by itself at this boot:

```bash
sudo journalctl -b -u portwatchman --no-pager -o cat | grep -E 'previous_boot|service_ready'
```

**Expect:** `service_ready` for this boot. After **Power Off** or **Reset** you also
see `service_previous_boot_state_cleared`; a normal shutdown or restart does not
show it. Then start `follow` and connect your approved USB: it shows `ALLOWED`, so
devices are being checked again after the boot. Unmount and disconnect it.

Keep every USB disconnected while the VM starts. A device that is already connected
when the service becomes ready keeps its access (see B6).

**Disarm:**

```bash
sudo systemctl disable --now portwatchman
cat ~/Desktop/evidence/FakeEvidence.txt
cat /sys/bus/usb/devices/usb*/authorized_default
```

**Expect:** the file opens again and every bus reads `1`. To open protected files as
the owner, disarm, use them, then arm again with `enable --now`.
`sudo systemctl stop portwatchman` disarms only until the next boot.

### B5. Full response: lock, destroy and power off

This test destroys both evidence files and powers off the VM. **Take a VM snapshot
first**, or use the one from A7, and revert to it afterwards to get the files back.

**Terminal B:** disarm, then list what would be destroyed (nothing is deleted).

```bash
sudo systemctl disable --now portwatchman
python3 src/responses/responses.py --config logs/quick-responses-destroy.json validate
python3 src/responses/responses.py --config logs/quick-responses-destroy.json run-action delete
```

**Expect:** `validate` lists `lock_session`, `delete` and `power`, and `would_delete`
lists only `FakeEvidence.txt` and `PW_Evidence.zip`. If either is missing, run A5
again with `--destroy`.

**Terminal B:** install this test's profile.

```bash
sudo python3 scripts/install_service.py --config logs/quick-service-destroy.json --replace-config
```

**Terminal A:** start `follow`.

```bash
sudo python3 /opt/portwatchman/src/daemon/portwatchman.py follow
```

**Terminal B:** arm (now only, not at boot) and check that the evidence is guarded.

```bash
sudo systemctl start portwatchman
sudo cat ~/Desktop/evidence/FakeEvidence.txt
```

Wait for `Ready. Response plan: lock_session, delete, power (APPLIED)` in Terminal A
and check that `sudo cat` shows `Permission denied`. Then connect a USB drive (in
VMware, choose **Connect to a virtual machine**).

**Expect:** Terminal A shows the drive as `BLOCKED (not on the allowlist)` and the
responses, the screen locks, then the VM shuts down by itself. A graceful shutdown
can take a while if Ubuntu is installing updates.

Start the VM with the drive disconnected from it, log in, and open a terminal in
`portwatchman`:

```bash
ls -la ~/Desktop/evidence
cat build/test-tmp/quickstart/restricted.txt
sudo journalctl -b -1 -u portwatchman --no-pager -o cat | grep -E '"enforcement_result"|"response_action"|protected_file_destroyed'
sudo python3 /opt/portwatchman/src/daemon/portwatchman.py --config /etc/portwatchman/service.json restore
```

**Expect:**

- `~/Desktop/evidence` no longer contains `FakeEvidence.txt` or `PW_Evidence.zip`
- `restricted.txt`, which is protected but not on the destroy list, still exists and
  opens (the service was not set to start at boot)
- the journal from the previous boot shows the `block` result, a `delete` response
  with `"ok":true` and the `power` response; it may also show
  `service_protected_file_destroyed` records if they were written before the shutdown
- `restore` clears the state left by the power-off

Revert to your snapshot to restore the files before testing again. Until then, a
start reports each destroyed file as `Protected file not found, skipped`.

**Real-use variant (second USB).** With a second USB that is not approved, install
`quick-service-deploy.json` instead of `quick-service-destroy.json`: your approved
drive stays allowed, and the second drive triggers the same lock, destroy and
power-off. This is how PortWatchman is meant to be used.

Deletion overwrites and removes the files. It does not guarantee that no copy is
left in snapshots, the VM's disk file on the host, or the filesystem journal.

### B6. USB connected during boot (known limitation)

This checks what happens when a device is connected before PortWatchman starts. It
needs a USB that is **not** on the allowlist (for example a second flash drive);
with only your approved USB the result looks the same either way, so skip B6 and
record it as a limitation.

**Terminal B:** disarm, install this test's profile, and arm now and at every boot.

```bash
sudo systemctl disable --now portwatchman
sudo python3 scripts/install_service.py --config logs/quick-service-deploy.json --replace-config
sudo systemctl enable --now portwatchman
```

Shut down the VM. Power it on and, while the boot screen is still showing (press
**Esc** to stay at the GRUB menu if it appears), connect the unapproved USB to the
VM. Let it finish booting, log in, and open a terminal in `portwatchman`:

```bash
sudo python3 /opt/portwatchman/src/daemon/portwatchman.py status
sudo journalctl -b -u portwatchman --no-pager -o cat | grep service_startup_inventory
lsblk -o NAME,TRAN,SIZE,FSTYPE,MOUNTPOINTS
```

**Expect (limitation):** the service is healthy, the inventory line lists the device
as already connected, and its storage appears in `lsblk`. A device that is present
before the service becomes ready keeps its access and does not trigger a response.

**Disarm before disconnecting it:**

```bash
sudo systemctl disable --now portwatchman
```

Reconnecting it while armed would trigger the applied response.

---

## If something goes wrong

| Problem | What to do |
|---|---|
| `bpftool` reports missing tools | Install `linux-tools-$(uname -r)`; see the [user manual](docs/USER-MANUAL.md#requirements-and-installation) |
| `Existing arm state found` or the service failed | Run the restore command below (state from before a restart is set aside automatically) |
| `install_service.py` says already installed, or you changed A5 and want the service to use it | Disarm (`sudo systemctl disable --now portwatchman`), then install the profile again with `--replace-config`. For code updates only, see the [update procedure](docs/USER-MANUAL.md#update-the-installed-tool) |
| `install_service.py` says saved service arm state exists | Run the background-service restore command below, then try again |
| `follow` shows nothing | It shows only new events: start it before arming, or add `--recent 50` |
| `check` reports a missing VM file | Run the A5 command again |
| No block or allow record when connecting | If you used `--single-bus`, the drive may be on another bus: stop, restore, and repeat A4 and A5 |
| The VM mouse or keyboard stops working | A virtual device reconnected and was blocked: use the VMware console to stop PortWatchman and restore |
| Screen does not lock | Wait 30 seconds (cooldown) and reconnect; check that the `Ready.` line says `APPLIED` (B3 profile installed) |

Restore after a failure or a power-off response (disarm the service first):

```bash
sudo python3 /opt/portwatchman/src/daemon/portwatchman.py --config /etc/portwatchman/service.json restore
```

After a failed terminal run, use the checkout instead:

```bash
sudo python3 src/daemon/portwatchman.py --config logs/quick-service-block.json restore
```

A drive that was blocked stays blocked until you disconnect and reconnect it.

## What this does not cover

Changing the installed settings, the sanitise response, and the other power modes
(force, immediate and reboot) are in the [user manual](docs/USER-MANUAL.md). Run
destructive responses only
on disposable data in a VM with a snapshot. Fuller checks of file protection are in
[VM-file verification](docs/VM-FILE-PROTECTION-TESTING.md).
