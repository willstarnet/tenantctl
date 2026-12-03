# Changelog

All notable changes are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.0] - 2026-12-02

### Added

- `--stream` prints a report as it comes together, one JSON object per line: `{"event":"start","sections":[...]}`,
  then `{"event":"section","section":...,"ms":...,"data":...}` as each section lands, then the usual envelope on
  one line. In a terminal, reports show which sections are still loading on stderr while they run.
- `--targets a,b,c` and `--targets-from <file|->` (one per line, `-` for stdin) run a command once per target, in
  one go: `tenantctl intune devices restart --targets PC1,PC2,PC3`. The output lists `{ target, ok, result | error }`
  per target and exits 1 if any failed; one target failing never stops the others. A destructive change previews
  every target and asks for approval once for the whole list, leaving out (and naming) targets that could not be
  found. In `confirmMode token` one confirm token covers the whole list.
- `--fresh` (or `TENANTCTL_FRESH=1`) ignores cached tenant data and refreshes it. Licenses (1 h), verified domains
  (24 h) and names you typed for users, groups and Conditional Access policies (5 min) are now remembered between
  runs, so repeated commands skip those lookups.
- `compare users <a> <b>` shows what differs between two people (groups, licenses and switched-off service plans,
  admin roles, Conditional Access policies that reach one and not the other, Intune apps and policies, MFA, devices,
  usage location) and ranks the differences that explain "it works for A but not for B", each with the command to
  fix it.
- `whatif signin <user> --app <app>` runs Conditional Access What If for a described sign-in (platform, country, IP,
  client type, risk, compliant device) and answers blocked, needs MFA, needs a compliant device or allowed, with the
  policies and controls behind it.
- `entra users clone-access --from <a> --to <b>` gives a user the groups and licenses another user has, adding only
  what they lack. Dynamic, on-premises, Exchange-managed and role-assignable groups and admin roles are never copied.
- `onboard user --like <colleague> --name "First Last" --upn <upn>` creates the account and copies the colleague's
  groups and licenses in one step; `--dry-run` shows the full plan.
- `investigate user <user>` answers "is this account compromised?": Identity Protection risk, sign-ins from the last
  48 hours compared with the rest of the window (new countries, apps and IPs, wrong passwords followed by a success,
  risky and legacy-auth sign-ins), inbox rules that forward or hide mail, mailbox forwarding, MFA methods added,
  admin roles granted, apps the user consented to and Defender alerts, ranked, each with the command to act on it.
- `contain user <user>` locks out a compromised account with one approval: block sign-in, reset the password
  (returned once), revoke sessions, clear mailbox forwarding and turn off suspicious inbox rules. Steps that would
  change nothing are left out; `--keep-enabled` and `--skip-password` drop those steps. Every step runs even if an
  earlier one fails, and the result lists each step's outcome.
- `offboard user <user> [--manager <user>] [--forward-to <user>]` runs the leaver checklist with one approval:
  disable, revoke sessions, convert the mailbox to shared, give the manager the mailbox and OneDrive, optional mail
  forwarding, hide from the address list, remove groups and distribution lists, remove licenses (only once the
  mailbox is shared) and retire Intune devices. `--dry-run` shows the full plan.
- More troubleshooting reports, each with a verdict and ranked findings that name the command to run next:
  - `troubleshoot teams <user>`: Teams licence and service plan, usage location, account, Teams sign-in failures,
    active Microsoft Teams incidents, presence, team count and the user's audio/video quality in recent calls.
  - `troubleshoot app <app>`: enterprise app disabled, assignment required with nobody assigned, expired or expiring
    secrets, certificates and SAML signing certificate, granted permissions, failed sign-ins across all users by
    error code, and the Conditional Access policies that name the app.
  - `troubleshoot enrollment <serial|user>`: Autopilot profile assignment, failed or stuck deployments (Enrollment
    Status Page phase and error), devices that enrolled but never checked in, the restrictions, device limit and
    ESP that apply to the user, and cleanup rules.
  - `troubleshoot app-install <device> <app>`: why an Intune app did not install on one device: install state with
    the error code explained, which assignments reach the device, exclusions, assignment filters evaluated against
    it, platform mismatch and last check-in.
  - `troubleshoot license <user>`: licence errors (no seats left, conflicting or missing plans, not sold in the
    usage location, duplicate attributes) in plain words, missing usage location, suspended subscriptions, plans
    still provisioning and plans switched off.
  - `troubleshoot group <group>`: type, dynamic rule and its processing errors, members and owners, parent groups,
    and everything that targets it (Conditional Access, Intune apps and policies, licences with failing members,
    app assignments, its team), flagging empty groups that policies target.
- Tenant hygiene reports under `report`, each a list (`--top`, `--all`, `--csv`) with counts in `summary` and the
  command that fixes each row:
  - `report stale [--days 90]`: enabled users with no sign-in for N days (licensed ones first, with their
    licences), guests who never signed in or went quiet, Intune devices not checked in and Entra devices not
    signed in.
  - `report license-waste`: licences on disabled or inactive accounts, SKUs already included in another SKU the
    same user has (E3 next to E5), SKUs with many unassigned units, and units, assigned and wasted per SKU.
  - `report mfa-gaps`: users without an MFA method (admins first), users on SMS/voice only, and whether security
    defaults or Conditional Access require MFA at all.
  - `report admins`: every privileged role holder, active or PIM-eligible, permanent or time-bound, with roles held
    through groups expanded; flags admins without MFA, guests and disabled accounts with roles, apps with
    privileged roles, partner (GDAP) access and a Global Administrator count under 2 or over 5.
  - `report external-sharing`: the tenant SharePoint/OneDrive sharing level, Microsoft 365 group and team sites
    that guests belong to, every guest with their last sign-in, and with `--link-days N` the Anyone links created
    in that window.

### Changed

- `troubleshoot user`, `troubleshoot device` and `troubleshoot tenant` answer within 10 s: a section still loading
  then (sign-in logs often take 15-60 s) is listed under `unavailable` with code `TIMEOUT` and the verdict says it
  is still loading. `--budget <seconds>` (or `TENANTCTL_BUDGET`) changes the wait; `--budget 0` waits for everything.
- Sections of one report asking Graph the same thing at the same time share one request.
- Exchange admin commands (permissions, forwarding, distribution lists, quarantine, holds, transport rules) no longer
  need PowerShell 7 or the ExchangeOnlineManagement module, and answer in about a second instead of several: they
  call Exchange Online directly. `TENANTCTL_PWSH` is gone.

## [0.2.4] - 2026-11-20

### Added

- `intune devices sync` follows the sync like the admin center's "Device sync status" pane: in an interactive
  terminal a live panel on stderr shows each stage (notifying the device, device connecting, policies,
  applications, scripts, compliance) with a progress bar, for up to 300 s. Elsewhere it still returns at once;
  `--wait-seconds N` waits and adds `sync.state` and `sync.stages` to the result, `--wait-seconds 0` never waits.
- `intune devices sync-status`: the stages and outcome of a device's latest sync, whoever started it.

## [0.2.3] - 2026-11-17

### Changed

- Approval dialogs and terminal prompts are readable: the action comes first, then the tenant and command, every
  warning in full, and the details as labelled, indented fields (short dates, yes/no, long lists cut to the first
  three) instead of a line of raw JSON. Very long previews end with a pointer to `--dry-run` for the rest.
- The terminal approval prompt asks `Approve this change? [y/N]` instead of making you type `APPROVE`; Enter or
  anything other than y/yes cancels.

## [0.2.2] - 2026-11-16

### Fixed

- `intune apps status` failed for every app: Microsoft removed the `installSummary` and `deviceStatuses` endpoints.
  It now reads the Intune app install reports, the same data as the admin center, and lists every targeted device
  with its install state (failed first), detail and error code. `--failed-only` keeps failed rows; `summary` is null
  until Intune has results for a newly assigned app. The `failures` field is replaced by `devices`.

## [0.2.1] - 2026-11-16

### Added

- Windows Autopilot from the command line:
  - `intune autopilot get`: a device found by serial, name or id, with its deployment profile and Intune record
  - `intune autopilot update`: set or clear the group tag, assigned user and display name
  - `intune autopilot delete`: deregister a device; refused while the device still has an Intune record
  - `intune autopilot import` and `intune autopilot imports`: import hardware hashes from a
    `Get-WindowsAutopilotInfo` CSV and track the import
  - `intune autopilot sync` and `intune autopilot sync-status`
  - `intune autopilot profiles list|get|assign|unassign`: deployment profiles and who gets them
  - `intune autopilot events`: deployment history with failures and phase durations
  - `intune autopilot list` gained `--group-tag` and `--enrollment-state`
- `intune enrollment list` and `intune enrollment get`: enrollment status pages, platform restrictions,
  device limits and Windows Hello for Business, with priorities and assignments.
- `entra devices delete`: deletes an Entra device after approval. The preview counts the BitLocker recovery keys
  that go with it and warns when the device is still in Intune or Autopilot.
- `entra devices settings`: who can join and register devices, MFA, device quota, local administrators and the
  Entra LAPS switch.
- `intune filters list` and `intune filters get`. `get` shows a filter's rule and every app and policy that uses
  it.
- `--filter`, `--filter-mode` and `--clear-filter` on `intune apps|compliance|config assign`: add, change or
  remove an assignment filter. Assignments now show the filter by name.
- `intune config get`: one configuration profile with its settings and assignments, for reading a policy back
  after a portal change.
- `intune config export` and `intune config create --file`: copy a settings catalog or endpoint security policy
  to JSON, edit it, and create it as a new policy.
- `intune compliance settings`: how many devices pass or fail each setting of a compliance policy.
- `intune tenant`: Apple push certificate, ADE and VPP tokens with days left, Managed Google Play, Mobile Threat
  Defense connectors and compliance settings, with warnings for anything expiring or off.
- `intune cleanup-rules list` and `intune cleanup-rules create` (the preview counts the devices it would hide).
- `intune rbac`: Intune roles with their assignments, scope tags and Multi Admin Approval policies.
- `intune scripts list` and `intune scripts status`: platform scripts, Remediations and macOS shell scripts,
  with per-device failures.
- `intune updates list` and `intune updates get`: update rings and feature, quality and driver update profiles,
  with the ones Windows Autopatch manages marked.
- `entra ca set-state`: turn a Conditional Access policy on, off or to report-only.
- `entra ca locations`: named locations with their ranges and the policies that use them; `--ip` checks
  whether an address is in one.
- `entra policies`: security defaults, user consent, guest invites, self-service sign-up, the admin consent
  workflow and authentication methods, with warnings where they differ from Microsoft's recommendations.

### Fixed

- `permissions` example and the `config init --mode app` hint suggested `--mode app`; the option is
  `--mode application`.
- Choice options accept any letter case: `intune devices list --os Windows` no longer fails.
- `intune apps|compliance|config assign` and `unassign` removed the assignment filter from every assignment
  they re-sent. They now read and write assignments through the beta API, which keeps the filters.
- `intune devices config-states` and `troubleshoot device` no longer hit Intune throttling, and now include
  settings catalog, administrative template and endpoint security policies. They read the per-device report
  the Intune admin center uses.
- `autopilot import` reads the UTF-16 CSV that Get-WindowsAutopilotInfo writes on Windows PowerShell 5.1.
- `entra devices delete` now detects Autopilot registrations, and points to `intune devices delete` then
  `intune autopilot delete` as Microsoft's order.
- Assign and unassign no longer send back the read-only `source` fields, refuse items whose assignments come
  from a policy set, and treat a configuration assignment in `remove` state as an exclusion.

### Security

- `next` commands and hints shell-quote tenant data, so a device, group or app name containing `$(...)` or
  backticks cannot run anything when an agent runs the suggestion.
- Destructive commands act only on the object the person approved: if the name resolves to another object by
  the time the change runs (or a confirm token is reused after that), nothing changes.
- `intune autopilot update` and `intune autopilot import` need approval like other destructive changes; an
  import is refused if the CSV changed after its preview. Changes need the whole serial, not part of it.
- `intune config export --out` never overwrites a file without `--force`, never writes through a symlink or into
  the tenantctl config folder, and creates the file readable only by you.
- Approval dialogs show every warning in full before the details are cut short.

### Changed

- Assignment output names the filter (`filter`) and calls its mode `filterMode` (was `filterType`).
- List results report the collection size as `meta.total` when Graph returns it; a truncated list says
  "50 of 62 shown" instead of only "more results exist". `entra groups members` always asks for the count.

### Removed

- The Scoop bucket. Windows installs use the PowerShell install script.

## [0.2.0] - 2026-11-10

### Changed

- Renamed from `m365` to `tenantctl`: the command, `TENANTCTL_*` environment variables (were `M365_*`), the
  config folder and the skill (`skills/tenantctl`). The first run moves an existing `m365` config folder and
  token-cache key, so profiles and sign-ins carry over.
- Destructive commands ask for approval in the same run: the dialog or terminal prompt shows the preview and the
  change runs once you approve. The two-step `--confirm` token remains only for `confirmMode token`.
- Windows reads the token-cache key through DPAPI in-process instead of starting PowerShell on every command.
- `entra groups get` and `intune assignments` return group member counts again.

### Added

- Prebuilt binaries for macOS (arm64, x64), Linux (x64, arm64, musl, baseline x64) and Windows (x64, arm64,
  baseline x64), install scripts for Linux and Windows, and a Homebrew tap.
- The Exchange "PowerShell 7 missing" hint names the install command for your OS.

## 0.1.0 - 2026-11-10 (not released)

### Added

- First version as `m365`: Entra ID, Intune, Defender, Exchange Online, SharePoint/OneDrive, Purview audit, Teams
  and service health commands, `troubleshoot` diagnostics, write gating with human approval, and an audit log.

[Unreleased]: https://github.com/willstarnet/tenantctl/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/willstarnet/tenantctl/compare/v0.2.4...v0.3.0
[0.2.4]: https://github.com/willstarnet/tenantctl/compare/v0.2.3...v0.2.4
[0.2.3]: https://github.com/willstarnet/tenantctl/compare/v0.2.2...v0.2.3
[0.2.2]: https://github.com/willstarnet/tenantctl/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/willstarnet/tenantctl/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/willstarnet/tenantctl/releases/tag/v0.2.0
