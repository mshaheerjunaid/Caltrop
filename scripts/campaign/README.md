# The Field Campaign

These files ran the campaign behind the main result. One server in Nuremberg was measured from four places every two hours, and each place had its own minutes within the two hours, so that the server normally faced one client at a time.

| Place | Machine | Starts at (UTC) |
|---|---|---|
| Al-Khobar | The study's laptop, behind a home 5G router | every even hour, on the hour |
| Helsinki | Hetzner CX23 | half past every even hour |
| Ashburn | Hetzner CPX11 | ten to every odd hour |
| Singapore | Hetzner CPX12 | quarter past every odd hour |

A slot opens 100 connections per tier and 100 to the TLS 1.3 baseline with quinn's standard initial window, and as many again against a second instance of the server whose window is 64,000 bytes. The two change places in the order from slot to slot. On the first day Helsinki also measured a copy of the server on dedicated cores between the two.

## Files

| File | Purpose |
|---|---|
| `provision.py` | Creates the cloud machines through the Hetzner Cloud API and writes their addresses to `servers.json` |
| `user-data.yaml` | Sets up each machine at its first boot, with chrony for the clock, room for large UDP buffers and an account that cannot log in |
| `caltrop-server.service`, `caltrop-server-wide.service` | The two instances of the server in Nuremberg |
| `deploy.sh` | Installs the client and its timer on the three cloud machines, and the server on the copy with dedicated cores |
| `caltrop-bundles` | The one command that the cloud machines' SSH key may run on a server, which hands over its current trust bundles |
| `campaign.sh`, `caltrop-campaign.service`, `caltrop-campaign.timer` | One slot on a cloud machine, and what starts it |
| `al-khobar.ps1` | The same slot on the laptop, started by Windows Task Scheduler |
| `summary.py`, `failures.py`, `server.py` | The analysis behind the campaign's tables on [the results page](../../docs/results.md) |
| `figure.py` | Draws the median time to first byte of every slot |

The laptop's script is the one that ran, with its paths changed to those of this repository and the name of the place written out for the client. The cloud machines ran `campaign.sh` and the service files exactly as they stand here.

## Running It Again

The address in `campaign.sh` and `al-khobar.ps1` belonged to the study's server, which no longer exists, so put your own there before anything else. The Nuremberg server has to exist before the scripts run. Its binaries were built on it with `cargo build --release` and the two service files started it, and `provision.py` looks for that server under the name `caltrop-field-nbg1`, together with its firewall `caltrop-field` and the SSH key `msbj-caltrop-field`. `deploy.sh` logs in with the key that `CALTROP_SSH_KEY` names and hands the cloud machines a second one, `~/.ssh/caltrop_bundles`, which the Nuremberg server has to accept for `caltrop-bundles` alone. The API token and the list of servers stay in the folder from which you run the scripts and never belong in the repository.

Both slot scripts also check the date before they measure, so set your own there as well. The client takes a new local port after a connection times out, and in the campaign every run kept one port from start to finish. Add `--keep-port` to the client's options if you want the same.
