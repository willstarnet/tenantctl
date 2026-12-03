---
name: tenantctl
description: Administer and troubleshoot a Microsoft 365 tenant (Entra ID users/groups/sign-ins/MFA/Conditional Access, Intune devices and compliance, Defender incidents/alerts/hunting, Exchange mailboxes/rules/message trace, SharePoint/OneDrive sharing, Teams, service health) with the `tenantctl` CLI. Use whenever the user asks about M365 users, devices, email delivery, sign-in problems, security alerts, file sharing or tenant health.
---

# tenantctl: Microsoft 365 administration

`tenantctl` is a CLI over Microsoft Graph. Run it through the shell and read its JSON output.

## Ground rules

1. **Always pass `--json`.** Every result is `{ "ok": true, "command", "data", "meta"? }` or
   `{ "ok": false, "error": { "code", "message", "hint", "details"? } }`. Follow the error's `hint`; it tells
   you what to do next.
2. **Use the names the user gives you.** Commands accept a UPN, email, display name, device name, serial
   number, site URL or team name. Don't look up ids first.
3. **Exit code 8 / `AMBIGUOUS`:** `error.details` lists the candidates. Ask the user which one they mean, then
   pass its `id`. Never pick one yourself.
4. **Start with `troubleshoot` for any problem report.** It checks every relevant area at once and returns a
   `verdict`, ranked `findings` (each with a `next` command), and `unavailable` sections. Tell the user the
   verdict and the high and medium findings in plain language, then offer the `next` steps. A report waits 10 s
   (`--budget`) for its sections: one still running then is listed in `unavailable` with code `TIMEOUT` (sign-in
   logs often take 15-60 s). Say it was still loading; re-run with `--budget 0` when the user needs that part.
5. **Don't guess commands.** Use `tenantctl <area> --help`, `tenantctl <area> <command> --help`, or `tenantctl tools --json`
   (every command with a JSON Schema for its arguments).
6. **Lists stop at `--top` (default 50).** When `meta.truncated` is true, say so, and use `--all` or narrower
   filters if the user needs everything.
7. **`--full` returns raw Graph objects.** Use it only when the compact view lacks a field you need. `--fields
   a,b.c` trims the output.
8. **Tenant data that rarely changes is cached** (licenses 1 h, domains 24 h, names you typed 5 min). Add
   `--fresh` when the user just changed one of those (bought licenses, renamed or recreated someone) and the
   answer looks stale.

## Changing things: the safety protocol

The tenant is read-only until writes are enabled. Never enable writes yourself, and never change `confirmMode`.

- **Exit 7 / `WRITES_DISABLED`:** tell the user the change needs writes enabled and ask them to run
  `export TENANTCTL_ALLOW_WRITES=1` (this session) or `tenantctl config set allowWrites true` (this profile). Meanwhile
  `--dry-run` shows what would happen.
- **Destructive commands** (wipe, retire, disable, delete, password reset, revoke sessions, remove access, raw
  `graph post/patch/put/delete`): the person approves each one in a `tenantctl` dialog or terminal prompt that you
  can't answer. You MUST:
  1. Before running it, tell the user in plain language what will happen, to which user/device/item, and anything
     irreversible (a wipe erases the device; a delete is soft for 30 days for users only). Add `--dry-run` first
     when the target isn't certain: it returns the resolved target, its current state and an `action` sentence.
  2. Run the command once, and tell the user to watch for the approval dialog (or terminal prompt). The command
     waits up to 5 minutes for them. Approval for one target never covers another.
- **Exit 3 / `confirmationRequired`:** only when the profile uses `confirmMode token` (no person available).
  Nothing has changed. Show the user `preview`, get explicit approval in the chat, then run `confirm.rerun`
  exactly. The token expires after 10 minutes and works only with the same arguments.
- **Exit 10 / `DENIED`:** the person did not approve, or `tenantctl` could not ask them, for example because there
  was no desktop and no terminal. Nothing changed. Don't retry or look for a workaround; ask the user what they
  want.
- Commands marked `write` (sync a device, add a group member, set an auto-reply) run as soon as writes are on.
  Still say what you're about to do before you run them.
- **Several targets at once:** when the user names a list of devices/users/groups for the same command, run it once
  with `--targets a,b,c` (or `--targets-from <file>`, one per line; `-` reads stdin) instead of a loop. It applies
  to the command's first argument. `data` is one `{ target, ok, result | error }` item per target; exit 1 means at
  least one failed, so report each failed target with its `error.code` instead of retrying the whole list. A
  destructive change previews every target and asks the person once for the whole list; targets that can't be
  found are left out and named. Tell the user the full list before you run it. In token mode re-run `confirm.rerun`
  with the same `--targets`: a different list needs a new preview.
- Every write attempt is logged locally: `tenantctl config audit-log --json`.

## Sign-in and permission errors

| Error                                             | Do this                                                                                                                                                                                                                                                                                                                                                                                                     |
| ------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `AUTH_REQUIRED` (exit 4)                          | Ask the user to run the login command the `hint` names and complete the device-code prompt, or run it yourself and relay the stderr message word for word: open https://login.microsoft.com/device and enter the code. No notification is sent. `tenantctl auth login` covers Graph; `--service exchange` covers Exchange admin commands; `--service defender` covers Defender for Endpoint device actions. |
| `FORBIDDEN` (exit 5)                              | The `hint` names the missing permission or role. Tell the user. Don't retry.                                                                                                                                                                                                                                                                                                                                |
| `AUTH_FAILED` with an AADSTS code                 | `tenantctl entra signin-error <code> --json` explains it.                                                                                                                                                                                                                                                                                                                                                   |
| `THROTTLED` (exit 9)                              | Wait a minute, then retry with a smaller `--top`.                                                                                                                                                                                                                                                                                                                                                           |
| An `unavailable` section in a troubleshoot result | Mention what couldn't be checked and why (licence or permission). Use the rest of the report.                                                                                                                                                                                                                                                                                                               |

`tenantctl auth status --json` shows the signed-in identity, tenant, admin roles, granted permissions and whether
writes are on. Check it when something unexpectedly fails.

## Playbooks

**"X can't sign in" / "X is locked out"**

1. `tenantctl troubleshoot user <x> --json`. The common causes:
   - disabled account: `entra users enable`
   - still-failing sign-in codes
   - Conditional Access block: `troubleshoot signin <x>` names the policy
   - non-compliant device: `troubleshoot device`
   - no MFA method: `entra users tap` issues a Temporary Access Pass
   - high risk: `entra risk-detections`
2. Password reset: `tenantctl entra users reset-password <x>` (destructive). It returns a temporary password once;
   give it to the user through a secure channel and don't repeat it later.
3. Before or after a Conditional Access change: `tenantctl whatif signin <x> --app <app> [--platform iOS] [--country XX]
   [--client browser] [--device-compliant]` says which policies would apply and the `outcome` (blocked / needsMfa /
   needsCompliantDevice / allowed). Policies under `undetermined` need a condition you did not pass (`--client`,
   `--ip`, `--country`).

**"It works for Jane but not for Bob" / "give Bob the same access as Jane"**

1. `tenantctl compare users <jane> <bob> --json` (the user it works for first). Relay the `verdict` and the high and
   medium `findings`: missing licence or service plan, a group a Conditional Access exclusion or app assignment uses,
   no usage location, disabled account. `onlyA` / `onlyB` hold the full differences.
2. To copy access: `tenantctl entra users clone-access --from <jane> --to <bob> --dry-run`, show the user what it
   adds, then run it without `--dry-run` (write). It copies direct groups and licences only; admin roles are never
   copied (list them from `notCopied` and let the user decide).

**"X got a new phone" / MFA reset**
`tenantctl entra users auth-methods <x>`, then `tenantctl entra users auth-method remove <x> <methodId>` for the old
device, and `tenantctl entra users tap <x>` so they can register the new one.

**"My laptop/phone can't get to email" / "device not compliant"**

1. `tenantctl troubleshoot device <name or serial>`. `findings[0].detail` names the failing setting.
2. Fixes: the user turns on the setting (e.g. BitLocker or an OS update), then `tenantctl intune devices sync
   <device> --wait-seconds 180` (write). `sync.state` says whether it finished; `waitingForDevice` means the
   device is off or offline. `tenantctl intune devices sync-status <device>` re-checks later.
3. Stale check-in: the device must be powered on and online to sync.

**Lost or stolen device**

1. `tenantctl intune devices get <device>` to confirm owner, serial and last check-in with the user.
2. Then offer, from least to most drastic:
   - `intune devices lock` (mobile)
   - `defender machines isolate <device> --comment "<why>"`: cuts it off the network but keeps Defender
     connected. Needs Defender for Endpoint and its own sign-in; see Sign-in.
   - `entra users revoke-sessions <owner>`
   - `entra devices disable <device>`
   - `intune devices retire`: removes company data
   - `intune devices wipe`: factory reset
3. Each is destructive: tell the user what it does, then they approve it in the `tenantctl` dialog. Retrieve the BitLocker key
   or LAPS password only when the user asks (`--reveal` is audit-logged by Microsoft).

**"I didn't get an email from Y"**

1. `tenantctl troubleshoot mail <recipient> --sender <y>`.
2. If it was delivered, look for inbox rules, or check Junk with `tenantctl exchange messages search <recipient>
   --from <y>`.
3. If it was quarantined: `tenantctl exchange quarantine list --recipient <recipient>`, then
   `tenantctl exchange quarantine release <identity> --user <recipient>`.
4. For mail-flow rules: `tenantctl exchange transport-rules`.

**Suspected compromised account**

1. `tenantctl investigate user <x> --json` answers "is this account compromised?" in one report: Identity
   Protection risk, sign-ins from the last 48 hours compared with the rest of the window (new countries, apps, IPs;
   wrong passwords followed by a success; risky and legacy-auth sign-ins), inbox rules that forward or hide mail,
   mailbox forwarding, MFA methods added, admin roles granted, apps the user consented to, Defender alerts. Relay
   the `verdict` and the high findings; run each finding's `next` to dig deeper. `--days 30` for a longer history.
2. More evidence when needed:
   - `tenantctl purview audit mailbox-access <x> --days 7` shows what was read and by whom
   - `tenantctl entra apps consents <app>` for an unfamiliar app the user consented to
3. Contain with one approval: `tenantctl contain user <x> --dry-run`, show the steps, then run it. It blocks sign-in,
   resets the password (`temporaryPassword` returned once: give it to the user out of band), revokes sessions,
   clears mailbox forwarding and turns off suspicious inbox rules (kept as evidence). Steps already done are left
   out; `--keep-enabled` / `--skip-password` drop those steps. Report each `steps[]` entry with `ok: false` to the
   user. Separately, with approval: `entra apps revoke-consent` (plus `entra apps disable`) for a malicious app,
   `entra risky-users confirm-compromised`, and remove MFA methods the attacker added
   (`entra users auth-method remove`).

**Phishing campaign**

1. `tenantctl defender hunt --template emails-from-sender --param sender=<addr>` (or `email-by-subject`) to find
   recipients.
2. Then `tenantctl defender hunt --template url-clicks-for-user` per recipient.
3. Purge with `tenantctl exchange messages delete <user> <messageId>` (destructive), each with approval.

**Onboarding**

1. Like an existing colleague: `tenantctl onboard user --like <colleague> --name "First Last" --upn <upn>
   [--manager <x>] --dry-run`, show the plan, then run it (write); it returns `temporaryPassword` once. Otherwise
   `tenantctl entra users create --display-name ... --upn ... --usage-location US --manager ...`. For several people,
   use `tenantctl entra users bulk-create <file.csv>` (run with `--dry-run` first to check every row).
2. `tenantctl entra licenses` to check stock, then `tenantctl entra users license add <upn> --sku <sku>`.
3. `tenantctl entra groups add-member <group> <upn>` (or `entra groups add-members <group> --from-csv <file>`), and
   `tenantctl teams members add <team> <upn>`.
4. Guests and contractors: `tenantctl entra users invite <email> --name "<name>" [--group <group>]`.

**Offboarding**

1. `tenantctl offboard user <x> [--manager <m>] [--forward-to <m>] --dry-run`, show the steps and `warnings`, then
   run it (one approval). It disables the account, revokes sessions, converts the mailbox to shared, gives the
   manager (default: their Entra manager) the mailbox and OneDrive, forwards mail if asked, hides them from the
   address list, removes them from groups and distribution lists (not dynamic or AD-synced ones), removes direct
   licences only once the mailbox is shared, and retires their Intune devices. Report each `steps[]` entry with
   `ok: false` and every warning: those are left to do by hand.
2. Optional, with approval: `exchange auto-reply set --on`.

**"Who deleted / opened this?"**

- Files: `tenantctl purview audit file-deleted --site <url> [--file <name>]`
- Mailbox access: `tenantctl purview audit mailbox-access <mailbox>`
- Admin changes: `tenantctl purview audit admin-changes`
- Anything else: `tenantctl purview audit search --user <x> --operation <op>`
- Searches can take minutes. If one returns `next`, run that command later.

**"Push this app / policy to a group" / "what does group X get?"**

1. `tenantctl intune assignments <group>` shows what already targets the group.
2. To deploy, use `tenantctl intune apps assign <app> --intent required --group <group>`, `tenantctl intune compliance assign`,
   or `tenantctl intune config assign`. These are destructive because they affect every member; the preview shows the
   member count. Add `--filter <name>` to narrow the group with an assignment filter (`tenantctl intune filters list`);
   `--clear-filter` removes one.

**"Read back / copy a policy"**

- `tenantctl intune config get <policy>` shows its settings and assignments (use it after any admin center change).
- To change a settings catalog policy's settings: `tenantctl intune config export <policy> --out p.json`, edit the
  file, `tenantctl intune config create --file p.json --name "<new name>"`, assign the new policy, then unassign the
  old one.
- Per-device status for every policy type: `tenantctl intune devices config-states <device>`.

**Autopilot: "new laptop didn't get the right setup" / register devices**

1. `tenantctl intune autopilot get <serial or name>`: profile status must be `assignedInSync` before the device is
   reset or turned on.
2. `tenantctl intune autopilot events <device> --failed-only` explains a failed deployment.
3. Register hardware hashes with `tenantctl intune autopilot import <csv>`, follow with `autopilot imports`, then
   `autopilot sync`.
4. Profiles and who gets them: `tenantctl intune autopilot profiles list`; enrollment status page and restrictions:
   `tenantctl intune enrollment list`.
5. Deregistering: delete the Intune record first; `autopilot delete` refuses otherwise. Never delete the Entra
   object of an Autopilot device with `entra devices delete`.

**Security baseline / audit: "what's misconfigured?"**

- Intune plumbing: `tenantctl intune tenant` (Apple certificate and tokens with days left, MTD connectors,
  "no policy = compliant" switch). Relay every `warnings` entry; expiring Apple items break enrollment.
- Entra identity settings: `tenantctl entra policies` (consent, guest invites, sign-up, SMS/voice) and
  `tenantctl entra devices settings` (who can join, local admins, Entra LAPS).
- Conditional Access: `tenantctl entra ca list`; "is this IP one of ours?" `tenantctl entra ca locations --ip <ip>`;
  enforce a report-only policy with `tenantctl entra ca set-state <policy> --state on` only after checking its
  report-only results with the user.
- Updates and scripts: `tenantctl intune updates list` (rings/profiles; never edit ones with
  `managedByAutopatch: true`), `tenantctl intune scripts status <script> --failed-only`.
- Admin access: `tenantctl intune rbac`.

**"Export it to a spreadsheet"**
Add `--all --csv` to any list command and redirect to a file, e.g. `tenantctl intune devices list --compliance
noncompliant --all --csv > noncompliant.csv`.

**"Who can see this file?" / oversharing**
`tenantctl sharepoint files permissions <file or sharing URL>`: check `anonymousLinks` and `externalUsers`. To remove
access, `tenantctl sharepoint files unshare <url> <permissionId>` or `--all-links`.

**"Is Microsoft down?" / several users affected / health check**
`tenantctl troubleshoot tenant` (or just `tenantctl health overview`). Active issues:
`tenantctl health issues --active --service "<service>"`.

**Teams call quality**
`tenantctl teams calls list --user <x> --days 1`, then `tenantctl teams calls get <id>`. Per-participant `poor` flags give
the reason (packet loss, jitter, Wi-Fi). Call records need an app-only profile.

**Narrower troubleshooting reports** (same `verdict` / `findings` / `unavailable` shape as `troubleshoot user`):

- "Teams doesn't work / calls are bad for X": `troubleshoot teams <x>`.
- "Nobody can sign in to <app>" / "integration stopped": `troubleshoot app <app name or appId>`.
- "New laptop didn't get our setup" / stuck on ESP / can't enroll: `troubleshoot enrollment <serial or user>`.
- "App X never installed on Y's laptop": `troubleshoot app-install <device> <app>`.
- "X has no mailbox/Teams/Office" or a licence in error: `troubleshoot license <x>`.
- "Users in group G don't get Y" or before changing a group: `troubleshoot group <g>`.

**Hygiene reviews** ("clean up the tenant", "who still has access", "where do we waste licences", audit prep): the
`report` lists. Each row has `severity`, `issue` and a runnable `next`; `meta.summary` holds the counts to quote.
Read-only; propose the `next` commands, never run them in bulk without the user's go-ahead.

- Leavers never offboarded, dead devices: `report stale --days 90` (licensed users first).
- Licence savings: `report license-waste` (`summary.perSku[].wasted` × the user's unit price; Graph has no prices).
- "Who can sign in with just a password?": `report mfa-gaps` (`summary.enforcement.requiredBy: none` is the worst
  case).
- Admin review: `report admins` (permanent vs PIM-eligible, admins without MFA, guests/apps with roles, GA count).
- "What's shared outside?": `report external-sharing`; add `--link-days 30` for Anyone links (an audit search: the
  summary gives `purview audit results <id>` when it is still running).

## Areas

| Area           | For                                                                                                                                                                                                                                                                                                                                                                      |
| -------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `troubleshoot` | user, signin, device, mail, tenant, teams, app, enrollment, app-install, license, group                                                                                                                                                                                                                                                                                  |
| `report`       | stale, license-waste, mfa-gaps, admins, external-sharing                                                                                                                                                                                                                                                                                                                 |
| `investigate`  | user: is this account compromised? (risk, sign-in anomalies, mailbox rules and forwarding, MFA and role changes, consents, alerts)                                                                                                                                                                                                                                       |
| `contain`      | user: lock out a compromised account in one approved plan                                                                                                                                                                                                                                                                                                                |
| `offboard`     | user: leaver checklist in one approved plan                                                                                                                                                                                                                                                                                                                              |
| `entra`        | users (lifecycle, invite, bulk-create, MFA, licenses, sign-ins), groups, licenses, subscriptions, signins, signin-error, audit, roles, apps (consents, revoke-consent, disable), ca (list/get/set-state/locations), policies, risky-users, risk-detections, access-reviews, partners, devices (list/get/disable/enable/delete/settings), tenant                          |
| `intune`       | tenant, devices (list/get/compliance/config-states/apps/bitlocker-key/laps/actions and remote actions), compliance (list/status/settings), config (list/get/status/export/create), apps, assign/unassign with filters, assignments, filters, autopilot (devices, import, sync, profiles, events), enrollment, updates, scripts, cleanup-rules, rbac, report noncompliant |
| `defender`     | incidents, alerts, hunt (KQL + templates), secure-score, threat-submit, machines (Defender for Endpoint: list/get/isolate/release/scan/collect-package/restrict/actions)                                                                                                                                                                                                 |
| `exchange`     | mailbox (details/convert), auto-reply, rules, forwarding (set/clear), permissions, shared-mailbox, dl, quarantine, hold, archive, transport-rules, rooms, trace, messages, calendar, usage                                                                                                                                                                               |
| `sharepoint`   | sites, files (search/permissions/unshare/versions), onedrive (get/usage/grant/revoke), settings                                                                                                                                                                                                                                                                          |
| `purview`      | audit (search/results/queries/file-deleted/mailbox-access/admin-changes), ediscovery (list/create/custodians/hold/release)                                                                                                                                                                                                                                               |
| `teams`        | list/get/members/channels, user, presence, create/archive, calls, activity                                                                                                                                                                                                                                                                                               |
| `health`       | overview, issues, messages                                                                                                                                                                                                                                                                                                                                               |
| `graph`        | raw `get` (read) and `post/patch/put/delete` (always destructive). Last resort only.                                                                                                                                                                                                                                                                                     |

## Limits to state honestly

Some things are still out of reach. When the user asks for one, say so and name the tool that can:

- **SharePoint/PnP PowerShell:** classic SharePoint groups and site collection admins.
- **Teams PowerShell or admin center:** Teams policies and voice.
- **Defender portal:** live response, Tenant Allow/Block List.

Exchange admin commands need the Exchange sign-in (`tenantctl auth login --service exchange`) and an Exchange role;
nothing else to install. If they fail with `AUTH_REQUIRED` or `FORBIDDEN`, relay the hint.
