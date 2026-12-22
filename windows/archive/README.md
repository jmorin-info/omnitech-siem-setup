# Superseded scripts: do not use

These scripts are kept for history only. They are **fully covered** by `../Install-OmniSiem-NinjaOne.ps1`, the single
script to deploy from NinjaOne.

| Archived script | Replaced by |
|---|---|
| `Deploy-SiemAgents-NinjaOne.ps1` | `Install-OmniSiem-NinjaOne.ps1` (Sysmon and Winlogbeat steps) |
| `Set-OmniAudit-NinjaOne.ps1` | `Install-OmniSiem-NinjaOne.ps1` (audit policy step) |

Running them in addition to the single script breaks nothing (they are idempotent and apply the same configuration),
but it is useless and doubles the run time on every machine.

The kit published by `95-kit-deploy.sh` already distributes the single script only: these files are not served to
endpoints. See [Endpoint agent kit](../../docs/agent-kit.md).
