# Wazuh Offline Dashboard

A single-file HTML dashboard (`auth-dashboard.html`) for investigating Wazuh logs **offline**. You give it exported Wazuh JSON log files, and it shows brute-force activity, suspicious logins and vulnerabilities. No Wazuh dashboard, indexer or internet connection is needed.

- Everything runs in your browser tab. Files are **never uploaded** and the page makes no network requests.
- Only your detection settings are saved, in the browser's local storage.
- There is nothing to install and no server is needed. Double-click `auth-dashboard.html`.

## Screenshots

Both screenshots use the built-in sample data (**Load sample data**), not real logs.

**Authentication tab**

![Authentication tab showing login attempts, flagged IPs, attempts over time and failures by host](screenshots/authentication.png)

**Vulnerability detections tab**

![Vulnerability detections tab showing severity counts, detections over time and active findings by host](screenshots/vulnerabilities.png)

## What it does

The dashboard reads two kinds of events and ignores everything else.

### Authentication tab

Reads events whose rule groups include `authentication_success`, `authentication_failed` or `authentication_failures` (SSH, PAM, `su`, Windows logons, syslog-forwarded devices).

- Summary tiles, attempts over time, and failures by host.
- **Flagged source IPs**, each rated critical, high or medium:
  - **Burst**: 6 or more failures from one IP within 5 minutes.
  - **Low and slow**: 20 or more failures from one IP within 24 hours without a burst.
  - **Distributed**: 5 or more distinct IPs failing against the same user on the same host within 15 minutes.
  - **Critical**: a successful login from the same IP on the same host within 15 minutes after an attack.
- Tables for hosts, accounts and source IPs. Select a row to filter the whole view.
- Merges the duplicate log lines one login produces (for example an sshd line plus a PAM line) into a single attempt.
- Skips noise such as cron and systemd-user PAM sessions, Windows service and system logons, and machine accounts ending in `$`. A checkbox in the settings turns them back on.
- Exports:
  - CSV and NDJSON of the current view.
  - IP list or Wazuh CDB list of flagged IPs, for use with active response.

### Vulnerability detections tab

Reads events in the `vulnerability-detector` rule group that carry a `data.vulnerability` block. It supports the Wazuh 4.8+ and the older 4.x formats, and documents exported from the `wazuh-states-vulnerabilities` index.

- Severity filters, with Active and Solved status tracked per finding (one CVE on one package on one host).
- Detections over time, most exposed hosts, most exposed packages and most widespread CVEs.
- Tables of findings, CVEs, hosts and packages, with CSV and NDJSON export.

## How to use it

1. Open `auth-dashboard.html` in any modern browser (Chrome, Edge or Firefox).
2. Load logs in one of these ways:
   - Click **Add files** and pick one or more files.
   - Click **Add folder**. Every subfolder is searched.
   - Drag and drop files or folders onto the drop zone.
   - Click **Load sample data** to try the dashboard first.
3. Use the time range, time zone (UTC or browser) and search box to narrow the view.
4. Open **Detection settings** to change the thresholds, add your own internal CIDR ranges (VPN or public ranges you own), or include noise events. Settings apply immediately.
5. Export what you need from the buttons in each panel.

### Accepted files

| Read | Skipped |
|---|---|
| `.json`, `.ndjson`, `.jsonl` and their `.gz` versions, for example `archives.json`, `ossec-archive-DD.json.gz`, `alerts.json`, `ossec-alerts-DD.json.gz` | `.log`, `.log.gz`, `.sum`, hidden and system files |

- A whole copy of `/var/ossec/logs` or a `YYYY/Mon/` backup tree can be loaded as is.
- Events that appear in more than one file (same day in alerts and archives, or a `.json` and its `.gz`) are counted once.
- Damaged or truncated `.gz` files are decoded as far as possible and the problem is reported.
- When you use **Add folder**, the browser may say it is "uploading" the folder. That is only the browser's wording. The files stay on your computer.

### Running through a local web server (optional)

Not required, but if you want one, bind it to loopback only and let the OS pick a free port:

```
python3 -m http.server 0 --bind 127.0.0.1
```

Keep log files out of the served folder.

---

## Getting the Wazuh logs

### Which logs to collect

| Log | Path on the manager | Contains |
|---|---|---|
| **Archives** (recommended) | `/var/ossec/logs/archives/archives.json` | Every event the manager received, including ones that raised no alert. Gives the most complete authentication history. |
| Alerts | `/var/ossec/logs/alerts/alerts.json` | Only events that became alerts (level 3 and above by default). Includes vulnerability detections. |

Rotation works the same way for both. The current file is plain JSON, and each day it is rotated and compressed:

```
/var/ossec/logs/archives/archives.json                        <- today, plain JSON
/var/ossec/logs/archives/2026/Dec/ossec-archive-01.json.gz    <- past days, gzip
/var/ossec/logs/alerts/alerts.json
/var/ossec/logs/alerts/2026/Dec/ossec-alerts-01.json.gz
```

Ignore the `.log` and `.log.gz` files next to them. The dashboard skips them.

### Step 0: Turn on JSON archiving (once, on the manager)

Archive logging is **off by default**. Without it there is no `archives.json`, and the dashboard only has alerts to work with.

In the manager's `ossec.conf`, inside `<global>`:

```xml
<global>
  <logall_json>yes</logall_json>
</global>
```

Then restart the manager. Archiving only records events from that point on. It cannot recover earlier events.

> Archives can grow large on busy environments. Check disk space and your retention policy before leaving this on. The data may also contain sensitive information from your hosts, so handle exported files accordingly.

---

### Option 1: systemd (package install on Linux)

The manager runs as the `wazuh-manager` service and the logs are on the host at `/var/ossec/logs`.

**Enable archiving**

```bash
sudo nano /var/ossec/etc/ossec.conf        # set <logall_json>yes</logall_json> in <global>
sudo systemctl restart wazuh-manager
```

**Collect the logs.** The files are owned by `wazuh`, so use `sudo`:

```bash
# Bundle archives and alerts (all rotated .json.gz files plus today's .json)
sudo tar -czf /tmp/wazuh-logs.tgz -C /var/ossec/logs archives alerts
sudo chown "$USER" /tmp/wazuh-logs.tgz
```

Then copy it to your workstation:

```bash
scp user@wazuh-server:/tmp/wazuh-logs.tgz .
tar -xzf wazuh-logs.tgz        # Windows 10/11 also ships tar
```

Add the extracted `archives` and `alerts` folders with **Add folder**.

To pick a single day, copy just that file, for example `/var/ossec/logs/archives/2026/Dec/ossec-archive-01.json.gz`.

---

### Option 2: Docker

This covers the official `wazuh-docker` single-node and multi-node stacks. The manager's `/var/ossec/logs` directory lives in a named volume.

**Find the container.** The name depends on your compose project:

```bash
docker ps --format '{{.Names}}' | grep manager
# single-node: single-node-wazuh.manager-1   (older versions: single-node_wazuh.manager_1)
# multi-node:  multi-node-wazuh.master-1 and multi-node-wazuh.worker-1
```

**Enable archiving**

The manager's `ossec.conf` is mounted from `config/wazuh_cluster/wazuh_manager.conf` in the `wazuh-docker` repo. Add `<logall_json>yes</logall_json>` to `<global>` there, then recreate the container so it takes effect:

```bash
docker compose restart wazuh.manager
```

If you edit the file inside the container instead, restart the container afterwards. The change is lost if the container is recreated without the mounted config.

**Collect the logs**

```bash
MGR=single-node-wazuh.manager-1

# Copy whole folders out of the container
docker cp $MGR:/var/ossec/logs/archives ./wazuh-archives
docker cp $MGR:/var/ossec/logs/alerts   ./wazuh-alerts
```

Or read directly from the volume on the Docker host (Linux, root required):

```bash
docker volume ls | grep wazuh_logs
sudo ls /var/lib/docker/volumes/single-node_wazuh_logs/_data/archives
```

On Docker Desktop for Windows or macOS, use `docker cp`. The volume path above is not directly reachable.

For a **multi-node** stack, collect from both the master and the worker containers. Events are analysed and logged on the node the agent reports to. Add both sets of folders. Duplicates are removed automatically.

---

### Option 3: Kubernetes

This covers the official `wazuh-kubernetes` deployment. By default it uses the `wazuh` namespace and two StatefulSets, whose pods are `wazuh-manager-master-0` and `wazuh-manager-worker-0`.

**Find the pods**

```bash
kubectl get pods -n wazuh
```

**Enable archiving**

The manager config is held in ConfigMaps (`wazuh/wazuh_managers/wazuh_conf/master.conf` and `worker.conf` in the repo). Add `<logall_json>yes</logall_json>` to `<global>` in each, apply, and restart the pods:

```bash
kubectl apply -k envs/local-env/        # or your own overlay
kubectl rollout restart statefulset/wazuh-manager-master -n wazuh
kubectl rollout restart statefulset/wazuh-manager-worker -n wazuh
```

**Collect the logs**

```bash
# Master node
kubectl cp wazuh/wazuh-manager-master-0:/var/ossec/logs/archives ./master-archives
kubectl cp wazuh/wazuh-manager-master-0:/var/ossec/logs/alerts   ./master-alerts

# Worker node (agents usually report here, so do not skip it)
kubectl cp wazuh/wazuh-manager-worker-0:/var/ossec/logs/archives ./worker-archives
kubectl cp wazuh/wazuh-manager-worker-0:/var/ossec/logs/alerts   ./worker-alerts
```

If `kubectl cp` fails (it needs `tar` in the container, and on Windows the `drive:` colon in local paths can confuse it), stream a tar through `exec` instead:

```bash
mkdir master-logs
kubectl exec -n wazuh wazuh-manager-master-0 -- tar cf - -C /var/ossec/logs archives alerts | tar xf - -C master-logs
```

Repeat for each worker pod (`wazuh-manager-worker-1` and so on, if you scaled it). Load every folder into the dashboard. Duplicates are removed automatically.

---

## Using flagged IPs back in Wazuh

The **Flagged source IPs** panel can export a Wazuh CDB list. To use it:

1. Copy the file to `/var/ossec/etc/lists/auth-flagged-ips` on the manager (inside the manager container or pod on Docker and Kubernetes).
2. Add `<list>etc/lists/auth-flagged-ips</list>` to the `<ruleset>` section of `ossec.conf` and restart the manager.
3. Match it in a custom rule with `<list field="srcip" lookup="address_match_key">etc/lists/auth-flagged-ips</list>` and attach your active response.

Each entry's value is its severity, so `lookup="address_match_key_value" check_value="critical"` acts on critical entries only.

## Limitations

- Raw log lines are kept for a sample of events per source (the first 5 and the latest 15) to save memory.
- Wazuh versions before 4.8 send no Solved events for vulnerabilities, so patched packages can still show as active. Use the Last seen column to spot them.
- Relays that write other devices' syslog to a file read by an agent are attributed to that agent.

## Licence

Released under the [MIT License](LICENSE).

The page embeds [fflate](https://github.com/101arrowz/fflate) 0.8.2 (MIT) as a fallback gzip decoder.
