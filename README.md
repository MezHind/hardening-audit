<h1 align="center">🛡️ hardening-audit</h1>

<p align="center">
  <b>A read-only Bash auditor that checks an Ubuntu Server against security hardening best practices.</b><br>
  <i>It checks and recommends. It never changes your system.</i>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/license-MIT-green" alt="MIT license">
  <img src="https://img.shields.io/badge/shell-Bash-4EAA25?logo=gnubash&logoColor=white" alt="Bash">
  <img src="https://img.shields.io/badge/tested%20on-Ubuntu%20Server%2026.04%20LTS-E95420?logo=ubuntu&logoColor=white" alt="Ubuntu 26.04">
  <img src="https://img.shields.io/badge/mode-read--only-blue" alt="Read-only">
  <img src="https://img.shields.io/badge/checks-14-orange" alt="14 checks">
</p>

---

## ✨ Features

- 🔍 **14 security checks**: SSH, firewall, accounts, permissions, password policy, patches, auditing, file integrity, sudo, kernel parameters
- ⚖️ **Weighted score**: every check has a severity (high = 3, medium = 2, low = 1)
- 📚 **Compliance mapping**: each check points to a CIS control family and an ISO/IEC 27001:2022 Annex A control
- 🧾 **Timestamped JSON report** in `reports/`, ready to be fed into other tools
- 🚦 **CI-friendly exit code**: `1` if a high-severity check fails, `0` otherwise
- 🔒 **Read-only by design**: no file is modified, nothing is installed

## 🚀 Quick start

```bash
git clone https://github.com/MezHind/hardening-audit.git
cd hardening-audit
chmod +x audit.sh
sudo ./audit.sh
```

> `sudo` is needed to read `/etc/shadow` and to run `sshd -T`.

## 📊 Results: before vs. after hardening

Tested on an Ubuntu Server 26.04 LTS virtual machine.

| State | Checks passed | Weighted score | Critical failures |
|---|---|---|---|
| 🔴 Before hardening | 7 / 14 | 57 % | 1 |
| 🟢 After hardening | 13 / 14 | 94 % | 0 |

**Before**

![Before hardening](screenshots/04_avant.png)

**After**

![After hardening](screenshots/05_apres.png)

> ℹ️ **Documented exception:** check `C14` stays in FAIL on purpose. `net.ipv4.ip_forward=1` is required by Docker on this machine, so forcing it to `0` would break container networking. A good audit reports; it does not blindly force.

## 🔎 Checks

| ID | Check | Severity | ISO/IEC 27001:2022 |
|---|---|---|---|
| C1 | SSH: root login disabled | 🟠 Medium | A.8.2 |
| C2 | SSH: password authentication disabled | 🔴 High | A.8.5 |
| C3 | SSH: `MaxAuthTries` ≤ 4 | 🟠 Medium | A.8.5 |
| C4 | Firewall active | 🔴 High | A.8.20 |
| C5 | No insecure service listening (telnet / ftp / rsh) | 🔴 High | A.8.9 |
| C6 | No account with an empty password | 🔴 High | A.5.17 |
| C7 | Only `root` has UID 0 | 🔴 High | A.8.2 |
| C8 | Sensitive file permissions (`passwd`, `group`, `shadow`, `sshd_config`) | 🟠 Medium | A.8.3 |
| C9 | Password expiration defined (`PASS_MAX_DAYS` ≤ 365) | 🟠 Medium | A.5.17 |
| C10 | No pending security updates | 🔴 High | A.8.8 |
| C11 | Audit logging active (`auditd`) | 🟠 Medium | A.8.15 |
| C12 | File integrity monitoring installed (AIDE) | 🟠 Medium | A.8.9 |
| C13 | No `NOPASSWD` sudo rule | 🔴 High | A.8.2 |
| C14 | Kernel hardening (`ip_forward`, redirects, syncookies, ASLR) | 🟠 Medium | A.8.9 |

## 🖥️ Example output

```text
[PASS] C1   SSH : connexion root désactivée
[PASS] C2   SSH : authentification par mot de passe désactivée
...
[FAIL] C14  Paramètres noyau durcis (réseau, ASLR) (medium)
       -> Corriger via /etc/sysctl.d/ : net.ipv4.ip_forward=1(attendu 0)

==============================================
 Contrôles réussis : 13 / 14
 Score pondéré     : 94%
 Échecs critiques  : 0
 Rapport JSON      : ./reports/audit_<host>_<date>.json
==============================================
```

<details>
<summary>📄 JSON report structure</summary>

```json
{
  "tool": "hardening-audit",
  "version": "0.1",
  "host": "<hostname>",
  "date": "<ISO 8601 timestamp>",
  "summary": {
    "total": 14,
    "passed": 13,
    "failed": 1,
    "critical_failed": 0,
    "weighted_score_percent": 94
  },
  "results": [
    {
      "id": "C1",
      "title": "...",
      "severity": "medium",
      "status": "PASS",
      "cis": "CIS Ubuntu - SSH (PermitRootLogin)",
      "iso27001": "ISO 27001:2022 A.8.2",
      "recommendation": ""
    }
  ]
}
```

</details>

## ⚠️ Limitations

- `C9` reads `/etc/login.defs`, which only applies to **new** accounts. Use `chage -l <user>` for existing ones.
- `C12` checks that AIDE is installed, not that its database is initialized.
- CIS references give the **control family**, not the exact recommendation number. Always check against the official CIS Benchmark.
- The script only reports the output language in French for now.
- Tested only on Ubuntu Server 26.04 LTS.

## 🗺️ Roadmap

- [x] 14 checks with severity, CIS family and ISO 27001 mapping
- [x] Timestamped JSON report and exit code
- [ ] NTP time synchronization check
- [ ] `unattended-upgrades` check
- [ ] SUID / world-writable files check
- [ ] Account lockout (`faillock`) check
- [ ] English output option (`--lang en`)
- [ ] Wazuh-friendly output

## 👩‍💻 Author

**Hind Elmezouari**, IT Security & Digital Trust engineering student (ENSA Agadir).
GitHub: [@MezHind](https://github.com/MezHind)

## 📄 License

Released under the [MIT License](LICENSE).
