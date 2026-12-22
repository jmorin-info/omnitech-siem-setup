# File-server collection for data-loss detection

> How to make Windows file servers report who reads files in a few sensitive folders, at a volume the SIEM and the local Security log can afford.

| | |
|---|---|
| **Audience** | Platform admin · Windows administrator · Security reviewer |
| **Components** | Windows Security events 4663 and 5140, Winlogbeat, pipeline `OMNI - Audit fichiers` (`59-file-audit.sh`) |
| **Configuration** | Advanced audit policy (File System), a read SACL on selected folders |

## Contents

- [Overview](#overview)
- [How it works](#how-it-works)
- [What the events can and cannot prove](#what-the-events-can-and-cannot-prove)
- [Deletions, shares and granted access](#deletions-shares-and-granted-access)
- [Choosing the folders](#choosing-the-folders)
- [Sizing](#sizing)
- [Operating it](#operating-it)
- [Pitfalls](#pitfalls)
- [Troubleshooting](#troubleshooting)
- [Security notes](#security-notes)
- [Related](#related)

## Overview

A file server is the main place where a copy of company data starts. Two Windows sources are useful and cheap:

| Source | Event | Tells you | Cost |
|---|---|---|---|
| Audit File Share | 5140 | A user connected to a share, with the client address | Low (one event per connection) |
| Audit File System plus a SACL | 4663 | A user read, deleted or re-secured a file in a monitored folder: account, file, process, access code | Proportional to activity in the monitored folders only |
| Same SACL | 4660 | A monitored object was deleted | One per deletion |
| Audit Authorization Policy Change plus the SACL | 4670 | Permissions on a monitored object changed, with old and new descriptors | One per changed object |

The detailed file-share audit (event 5145, one event per file operation on every share) is deliberately **not**
recommended: on a domain it produces millions of events per week, mostly from domain controllers reading
policy files, and it adds no information that 4663 does not give for the folders that matter.

Event 4663 carries no byte count. "Download volume" is therefore the **number of files read** by an account in a
window, which is what the mass-read detections use.

## How it works

```mermaid
flowchart LR
  A[Users and apps]:::src -->|SMB read| B[File server<br/>read SACL on 3-4 folders]:::src
  B -->|Event 4663| C[Security log]:::store
  C --> D[Winlogbeat]:::ingest
  D --> E[Pipeline OMNI - Audit fichiers]:::proc
  E -->|file_path, user, process| F[Graylog stream]:::store
  E -.->|DFS-R reads dropped| G[(discarded)]:::store
  F --> H[Mass-read detections]:::detect
  B -. replication .-> R[DFS-R partner server]:::src
  classDef src     fill:#0A0F1C,stroke:#22D3EE,color:#E5E7EB,stroke-width:1.5px
  classDef ingest  fill:#0A0F1C,stroke:#3B82F6,color:#E5E7EB,stroke-width:1.5px
  classDef proc    fill:#0A0F1C,stroke:#A78BFA,color:#E5E7EB,stroke-width:1.5px
  classDef store   fill:#0A0F1C,stroke:#94A3B8,color:#E5E7EB,stroke-width:1.5px
  classDef detect  fill:#0A0F1C,stroke:#F59E0B,color:#E5E7EB,stroke-width:1.5px
  classDef respond fill:#0A0F1C,stroke:#EF4444,color:#E5E7EB,stroke-width:1.5px
  classDef ui      fill:#0A0F1C,stroke:#00E5A0,color:#E5E7EB,stroke-width:1.5px
```

The scope is defined **on the server**, by the SACL: only reads of files below an audited folder generate 4663.
The SIEM then tags every remaining non-machine 4663 as `file_sensitive_access`.

Two details keep the SACL cheap:

- The audit entry applies to **files only** (object inherit, inherit-only on the folder itself). Browsing a
  folder with Explorer does not log anything, only opening a file does.
- The audited principal is **Domain Users** rather than Everyone. Services running as the machine account
  (DFS Replication, antivirus, backup agents, volume services) are not members, so they never generate an
  event. The pipeline still drops DFS-R reads (`omni-file-12-dfsr-noise`) in case a site audits Everyone.

## What the events can and cannot prove

| Observation | Level | Comment |
|---|---|---|
| A named account read a file in a monitored folder | Observed | Account, path and process come from the server itself |
| A user opened many files in a short time | Observed, count only | No bytes, no content |
| Reads on a replica server | Observed there only | Each DFS-R member needs its own audit policy |
| Content leaving the network | Not provable here | Combine with network and cloud sources in the correlation layer |

## Deletions, shares and granted access

The same SACL carries three access rights, and the access code in the event tells them apart:

| Question | Event | How to read it |
|---|---|---|
| Which files did an account delete? | 4663 with `%%1537` (DELETE), then 4660 | `file_access_delete:true` and the `user` field |
| Which permission changes did an account make? | 4663 with `%%1539` (WRITE_DAC), then 4670 | `file_perm_changed:true`, `file_sd_old`, `file_sd_new` |
| Who was granted access to a folder? | 4670 for direct ACL edits, **and** group membership changes | See below |
| Which shares were created, changed or removed? | 5142, 5143, 5144 | Already collected from the file servers |
| Which accesses were refused? | 5145 (failure only) | Useful for unusual-access detections; the failure-only setting stays |

Folder permissions are normally granted **through directory groups**, not by editing the ACL. The view "access
granted to an account" must therefore combine two sources:

1. 4670 on the folder (someone edited the ACL directly), and
2. membership changes of the groups that appear in that ACL: 4728 (global group), 4732 (domain-local group) and
   4756 (universal group) for additions, 4729, 4733 and 4757 for removals. They are logged on the domain
   controllers.

```text
event_id:(4728 OR 4732 OR 4756 OR 4729 OR 4733 OR 4757) AND winlogbeat_winlog_event_data_TargetUserName:FIC_*
```

Adjust the group-name pattern to your naming convention. `MemberName` holds the member's distinguished name and
`SubjectUserName` the administrator who made the change.

The old and new security descriptors of a 4670 contain raw SIDs. The pipeline does not resolve them: the
correlation layer resolves SIDs to names with a directory lookup and keeps only the difference between the two
descriptors.

Scripts that rewrite folder permissions in bulk produce one 4670 per object when run on an audited folder. Expect
a burst and exclude the administrator's session for that window in the detection, not in the collection.

DFS Replication applies deletions and permission changes on the partner server as the machine account, through
`DFSRs.exe`. Auditing Domain Users instead of Everyone avoids these events at the source, and the rule
`omni-file-12-dfsr-noise` drops them if a site audits Everyone.

## Choosing the folders

Pick three or four folders where a mass read would matter and where the daily read count is modest. Decide with
a measurement, not a guess:

| Criterion | Good candidate | Poor candidate |
|---|---|---|
| Sensitivity | Personnel files, accounting, contracts | Public software shares |
| Access list | A handful of named groups | The whole domain with heavy daily use |
| Activity rate | Tens to hundreds of opens per day | Thousands of opens per day (CAD, project trees) |
| Replication | Replicated folders are covered on both servers | Folders excluded from replication need their own server |

Estimate the rate with a snapshot of open handles per share, taken three times a few minutes apart. It counts
only, closes nothing:

```powershell
Invoke-Command -ComputerName fs01 -ScriptBlock {
  Get-SmbOpenFile | Group-Object { ($_.Path -split '\\')[1] } | Sort-Object Count -Descending |
    Select-Object Name, Count
}
```

## Sizing

Collect two numbers before enabling anything.

| Number | How | Use |
|---|---|---|
| Local Security log throughput | Records in the log divided by the time between the oldest and newest record | Local retention if the forwarder or the SIEM is down |
| Open handles per audited folder | The snapshot above | Rough read rate: events per day ≈ handles × 5 to 20 turnovers over a working day |

Deletions add to the count: office applications save by renaming and deleting, so an edit-heavy folder can double the volume of a read-only audit. Measure, then drop the delete and permission rights if needed.

Example: a 2 GB Security log holding 1.4 million records spanning 2.9 days gives about 490 000 events per day
and a local buffer of about 2.9 days. A few thousand extra 4663 per day change that by about 1 percent, but a
folder tree with 600 open handles could add tens of thousands per day, which is why such trees are left out of
a pilot. The effective buffer is the smaller of the log capacity and the forwarder's `ignore_older` window (168 hours).
With 490 000 events a day, a 2 GB log keeps about 2.9 days; raise `SecurityLogMB` on busy file servers only if you need a
longer outage tolerance (about 5 GB for 7 days). The 2 GB default is sized for endpoints, not for busy servers.

Run a 48-hour pilot, then count 4663 per root folder and per account before widening the scope:

```powershell
Invoke-Command -ComputerName fs01 -ScriptBlock {
  Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4663; StartTime = (Get-Date).AddHours(-48) } |
    ForEach-Object { ([xml]$_.ToXml()).Event.EventData.Data | Where-Object Name -eq 'ObjectName' |
      ForEach-Object { ($_.'#text' -split '\\')[0..2] -join '\' } } |
    Group-Object | Sort-Object Count -Descending | Select-Object -First 10 Name, Count
}
```

## Operating it

1. **Enable the audit sub-category** on the file servers only, by Group Policy, never by local `auditpol`
   (see [Pitfalls](#pitfalls)). In the advanced audit policy set *Object Access > Audit File System* to
   **Success**. Keep *Audit Detailed File Share* at **Failure** only. For permission changes (4670) also set
   *Policy Change > Audit Authorization Policy Change* to **Success**: the endpoint baseline sets it, but file
   servers are managed by Group Policy and do not receive the baseline.
2. **Check the effective policy** on each server:

   ```powershell
   auditpol /get /subcategory:"{0CCE921D-69AE-11D9-BED3-505054503030}" /r
   auditpol /get /subcategory:"{0CCE9231-69AE-11D9-BED3-505054503030}" /r   # Authorization Policy Change, needed for 4670
   ```

3. **Export the current SACL** of every folder before touching it. This is the rollback state:

   ```powershell
   $folders = 'S:\Finance', 'S:\HR'
   $folders | ForEach-Object {
     [pscustomobject]@{ Path = $_; Sddl = (Get-Acl -LiteralPath $_ -Audit).GetSecurityDescriptorSddlForm('Audit') }
   } | ConvertTo-Json | Set-Content -Encoding UTF8 .\sacl-before.json
   ```

4. **Apply** the minimal entries during a quiet period, after approval: Domain Users, Success, one entry for
   files (read, delete, change permissions) and one for folders (delete, change permissions). Writing only the
   audit section leaves owner and access rules untouched.

   ```powershell
   $sid = New-Object Security.Principal.SecurityIdentifier('<DOMAIN_SID>-513')   # Domain Users
   $files   = New-Object Security.AccessControl.FileSystemAuditRule($sid, 'ReadData, Delete, ChangePermissions',
                'ObjectInherit', 'InheritOnly', 'Success')
   $dirRule = New-Object Security.AccessControl.FileSystemAuditRule($sid, 'Delete, ChangePermissions',
                'ContainerInherit', 'None', 'Success')
   foreach ($p in $folders) {
     $dir = New-Object IO.DirectoryInfo($p)
     $acl = $dir.GetAccessControl('Audit')
     $acl.AddAuditRule($files); $acl.AddAuditRule($dirRule)
     $dir.SetAccessControl($acl)
   }
   ```

5. **Measure** for 48 hours with the snippet above, then widen or reduce the folder list.
6. **Roll back** from the export if the volume is higher than planned:

   ```powershell
   foreach ($e in Get-Content .\sacl-before.json -Raw | ConvertFrom-Json) {
     $dir = New-Object IO.DirectoryInfo($e.Path)
     $acl = $dir.GetAccessControl('Audit')
     foreach ($r in $acl.GetAuditRules($true, $false, [Security.Principal.SecurityIdentifier])) { [void]$acl.RemoveAuditRuleSpecific($r) }
     if ($e.Sddl) {
       $old = New-Object Security.AccessControl.DirectorySecurity
       $old.SetSecurityDescriptorSddlForm($e.Sddl, 'Audit')
       foreach ($r in $old.GetAuditRules($true, $false, [Security.Principal.SecurityIdentifier])) { $acl.AddAuditRule($r) }
     }
     $dir.SetAccessControl($acl)
   }
   ```

7. **Apply the pipeline change** on the SIEM host, then re-run the alert and dashboard installers:

   ```bash
   cd /opt/omni-siem/repository && ./59-file-audit.sh
   ```

   To roll back, check out the previous revision of `59-file-audit.sh` and run it again (rules are updated in place).

> [!IMPORTANT]
> A SACL set on a folder is propagated by NTFS to every existing file below it. On a DFS-R replicated folder
> that is one small security-only change per file to replicate. Start with small folders, outside backup
> and peak hours, and watch the replication backlog.

## Pitfalls

**A scheduled baseline resets the audit policy.** An endpoint installer that runs `auditpol /restore` with a
baseline file puts *File System* back to *No Auditing* every time it runs. The Group Policy value comes back at the
next policy refresh, so the server is blind for the length of that window, every day, at the same hour. Detect it
with event 4719 (system audit policy changed): a removal followed by an addition, by the machine account, each day.

Correct method: let Group Policy be the only owner of the audit policy on file servers. Run the endpoint
installer there with its audit step disabled (`-SkipAudit`), set per device group in the management console. The
baseline of the domain-wide policy already covers every other sub-category.

**Removable media share the event.** With *Audit Removable Storage* enabled on workstations, file operations on a
USB drive are also 4663, with a device path such as `\Device\HarddiskVolume7\...` instead of a drive letter. The
pipeline now tags them `file_removable` and no longer `file_sensitive_access`, so the two populations do not mix.

**Each replica has its own policy.** Group Policy targeting by computer account means a replica server needs its
own audit setting. The read SACL itself may arrive through replication of security descriptors; verify it on the
replica with `Get-Acl -Audit` instead of assuming it.

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| No 4663 although the SACL exists | *Audit File System* is off or was reset | Check `auditpol` and event 4719; remove the competing `auditpol /restore` |
| 4670 never appears although 4663 does | *Audit Authorization Policy Change* is off on the file server | Enable it by Group Policy and check it with the second `auditpol` command above |
| Gap in 4663 at the same hour every day | Scheduled baseline restore (see Pitfalls) | Disable the audit step of the installer on file servers |
| Flood of 4663 from the machine account | Audited principal is Everyone | Audit Domain Users, or keep the DFS-R drop rule |
| 4663 with a device path tagged as sensitive | Old pipeline revision | Apply the revised `59-file-audit.sh` |
| Security log wraps in under 3 days | Throughput exceeds the log size | Raise the maximum log size; keep the forwarder healthy |

## Security notes

- The SACL, the audit policy and the exported SACL files are sensitive: they reveal what is monitored. Keep the
  export outside any shared location.
- Detection only: nothing here blocks or changes access.
- Events name employees. Define purpose, retention and information of staff before enabling in production.

## Related

- [Nextcloud collection](collection-nextcloud.md)
- [Detections](../detections.md)
- [Agent kit](../agent-kit.md)

---
<p align="center"><a href="../README.md">Documentation hub</a></p>
