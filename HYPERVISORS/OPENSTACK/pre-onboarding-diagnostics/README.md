# OpenStack Pre-Onboarding Diagnostics

A read-only Python script that checks whether an OpenStack environment is ready to be added to Rubrik Security
Cloud (RSC). Run it **before** adding the environment, with the same service account and settings you will enter
in RSC. It runs the checks Rubrik depends on and writes a report: each check gets **Pass**, **Warning** or
**Fail**, with the value found, the expected value and a fix, and the report ends with a **Ready** or **Not Ready**
verdict.

## Prerequisites

- **Python 3.10 or later** on Linux, macOS or Windows. Only the Python standard library is used, so there is
  nothing to install and the script works on hosts without internet access.
  - **Python 3.13 or later is recommended** if you don't enter a CA certificate in RSC and any service endpoint URL
    contains the project ID. Checking that such an endpoint is trusted needs Keystone's full certificate chain,
    which only Python 3.13+ exposes. On older versions the script reports a Warning for that endpoint instead of a
    Pass or Fail.
- **Network access** over HTTPS to the Keystone URL and to every service endpoint in the catalog (Nova, Glance,
  Neutron, Cinder).
- **The service account Rubrik will use**: username, password, the name of its domain, and the region.
- **Supported Rubrik cluster versions:** 9.6.2, 9.6.3, and 9.7 or later. Enter your cluster's actual version; the
  script applies the requirements of the newest listed version at or below it. If you don't enter a version, the
  latest is assumed.
- **Direct network access.** The script connects straight to OpenStack and does not use proxy settings, the same
  way the Rubrik cluster connects.

## Download

The script needs two files in the same folder: `openstack_preonboarding_check.py` and `baseline.json` (the
requirements for each Rubrik version). Download both, or clone the repository.

Clone the repository:

```bash
git clone https://github.com/rubrikinc/rubrik-sizing-scripts.git
cd rubrik-sizing-scripts/HYPERVISORS/OPENSTACK/pre-onboarding-diagnostics
```

Or download only the two files (Linux and macOS):

```bash
BASE=https://raw.githubusercontent.com/rubrikinc/rubrik-sizing-scripts/master/HYPERVISORS/OPENSTACK/pre-onboarding-diagnostics
curl -fO "$BASE/openstack_preonboarding_check.py" -fO "$BASE/baseline.json"
```

On Windows (PowerShell):

```powershell
$base = "https://raw.githubusercontent.com/rubrikinc/rubrik-sizing-scripts/master/HYPERVISORS/OPENSTACK/pre-onboarding-diagnostics"
Invoke-WebRequest "$base/openstack_preonboarding_check.py" -OutFile openstack_preonboarding_check.py
Invoke-WebRequest "$base/baseline.json" -OutFile baseline.json
```

If the host you run it on has no internet access, download the two files elsewhere and copy them to that host.
The script itself only connects to your OpenStack endpoints.

## Where to run it (recommended)

Run the script from the network the Rubrik cluster is in, or will be deployed in: for example, a jump host in the
cluster's subnet that uses the same DNS servers and proxy rules. The reachability and TLS results are only valid
for the host the script runs on. If you run it from somewhere else, a Pass for those checks does not prove the
Rubrik cluster can reach OpenStack.

Other recommendations:

- Enter exactly the values you will type in RSC. The region and domain are case-sensitive, and RSC uses the
  Keystone URL exactly as typed.
- If you will enter a CA certificate in RSC, pass the same file with `--cacert`.
- Pass the proxy VM settings (`--proxy-project`, `--proxy-network`, `--proxy-security-group`) to check the proxy
  network before deployment.
- Re-run the script after every fix until the verdict is Ready.

## Usage

Run the script and answer the prompts. Enter each value exactly as you will enter it in RSC; press Enter to accept
a default or skip an optional value. An invalid answer is asked again. On Windows, use `py -3` (or `python`) in
place of `python3`.

```text
$ python3 openstack_preonboarding_check.py
Enter the values exactly as you will enter them in RSC.

Keystone URL (for example https://keystone.example.com:5000/v3): https://keystone.example.com:5000/v3
Service account username: rubrik-svc
Domain name of the service account (for example Default): Default
Region (case-sensitive): RegionOne
Endpoint interface [public/internal/admin] (default public):
CA certificate file you will enter in RSC (press Enter to skip):
Rubrik cluster version (press Enter for the latest):
Check the proxy VM network settings? [y/n] (default n): y
Proxy VM project (name or ID): rubrik
Proxy VM network (name or ID): proxy-net
Proxy VM security group (name or ID): rubrik-proxy

Password for rubrik-svc (hidden):
```

The password is always typed at a hidden prompt. It is never a command-line flag, never read from an environment
variable, and never written to the report. The script does not read any environment variables.

To run it without prompts (for example from another script), pass the values as flags. Any required value you
leave out is still prompted for, and so is the password. Optional values (interface, CA, version, proxy settings)
are only asked for when no required value is given as a flag; otherwise they keep their flag values or defaults.

```bash
python3 openstack_preonboarding_check.py \
  --auth-url https://keystone.example.com:5000/v3 \
  --username rubrik-svc --user-domain Default --region RegionOne \
  --interface internal --cacert ./openstack-ca.pem --cdm-version 9.6.3 \
  --endpoint-override compute=https://nova.example.com:8774/v2.1 \
  --proxy-project rubrik --proxy-network proxy-net --proxy-security-group rubrik-proxy \
  --output-dir ./reports
```

| Input | Required | Description |
| :---- | :---- | :---- |
| `--auth-url` | Yes | Keystone v3 URL, for example `https://host:5000/v3` |
| `--username` | Yes | Service account username |
| `--user-domain` | Yes | Name of the user's domain (for example `Default`) |
| `--region` | Yes | Region name |
| `--interface` | No | Endpoint interface: `public` (default), `internal` or `admin` |
| `--cacert` | No | PEM file with the CA certificate you will enter in RSC |
| `--cdm-version` | No | Rubrik cluster version, for example `9.6.3` or `9.7.2`. If left out, the latest version is assumed |
| `--endpoint-override` | No | `TYPE=URL` for each endpoint override you will enter in RSC (`compute`, `image`, `network`, `block-storage`). Flag only; not prompted for |
| `--proxy-project`, `--proxy-network`, `--proxy-security-group` | No | Proxy VM settings (names or IDs) |
| `--output-dir` | No | Folder for the reports (default: current folder) |

## Reading the report

The script prints a summary and writes two files: `openstack-readiness-<time>.json` and
`openstack-readiness-<time>.html`. See [sample-report.html](sample-report.html) for an example.

| Status | Meaning |
| :---- | :---- |
| Pass | Meets what Rubrik needs |
| Warning | Rubrik may work, but something is risky or could not be fully confirmed; read the fix |
| Fail | Adding the environment, inventory refresh, backup or restore will fail until this is fixed |
| Not checked | The script cannot check this, or the input it needs was not given |

The verdict is **Ready** when no check fails. The readiness score counts each Pass as 1 and each Warning as half.
The exit code is 0 for Ready and 1 for Not Ready.

The verdict, not the score, says whether the environment can be added: a single Fail makes it Not Ready, even with
a high score such as 90/100. The score only shows how much of the environment already meets what Rubrik needs.

The reports contain the host name it ran from, the username, the Keystone URL and endpoint URLs (never the password
or tokens). They are written so that only your user can read them. Treat them as internal and review them before
sharing.

## What it checks

| Category | Check |
| :---- | :---- |
| Identity & Auth | Keystone URL format; login (system scope, then the user's domain); project access (a token for every visible project); domain access (list the account's domains); Keystone read access (list regions). After login, Keystone calls go to the catalog's identity endpoint, as Rubrik's do |
| Compute | Nova read access in every project: servers, server interfaces, key pairs, flavors, availability zones |
| Storage | Cinder read access in every project: volumes and volume types |
| Networking | Neutron read access in every project: networks and security groups. Proxy networking: network visible and ACTIVE, an IPv4 DHCP subnet with free IPs, security group allows TCP 12800–12801 inbound |
| Image Service | Glance read access in every project: images |
| SSL/TLS | Certificates for Keystone, the catalog's identity endpoint when it is on another host, and each service endpoint; TLS 1.2 support |
| API Endpoints | Region exists (exact match) with a Keystone endpoint; Nova, Glance, Neutron and Cinder endpoints present; each service found the same way Rubrik finds it; endpoint overrides |
| Versions & Releases | Nova microversion 2.70 and Cinder microversion 3.64 or later |

## What it does not check

- **Write permissions.** Backup, restore and proxy VM deployment need write rights, which can only be tested by
  writing, so this read-only script does not check them. See
  [OpenStack virtual machine onboarding prerequisites](https://docs.rubrik.com/en-us/saas/openstack/openstack_vm_onboarding_prerequisites.html)
  for the access Rubrik needs.
- **Traffic from the Rubrik cluster itself**, including cluster-to-proxy VM traffic on ports 12800–12801. The
  script only sees the security group rules.
- **Ceph storage settings.**

## Safety

- **Read-only.** The script sends only GET requests, plus the Keystone token request. Any other request is refused
  in code.
- **One password attempt per run.** The password is sent once; every other login reuses the resulting token, so a
  typo does not count as several failed logins against an account lockout policy. The only exception: if Keystone
  refuses the credentials (HTTP 401) and the domain value looks like a domain ID (32 hex characters, or `default`,
  the ID of Keystone's default domain, whose name is `Default`), it is tried once more as an ID, to tell you whether
  you entered the ID instead of the name. That makes at most two attempts. A `http://` Keystone URL is reported and
  the password is not sent.
- **No secrets in output.** The password and tokens are never printed or written to the reports.
- **Light on the cloud.** List calls ask for one item (`limit=1`) where the API allows it.

## Known limits

- When no CA is given and a service endpoint has the project ID in its URL, Rubrik trusts that endpoint through
  Keystone's certificate chain. Comparing the two chains needs Python 3.13 or later. On older versions, the script
  reports a Warning unless the endpoint presents the same certificate as Keystone.
- Free IP addresses on the proxy network can usually only be read with an admin role. Without it, the script
  reports a Warning instead of a Pass.
