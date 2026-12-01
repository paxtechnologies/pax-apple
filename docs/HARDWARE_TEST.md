# Hardware test checklist (v0.8.0)

Everything here was tested only with mocks and on Linux/macOS CI. These checks need a real Mac and a
real iPhone. Note the result (pass/fail + one line) next to each, and the macOS/iOS version.

Before you start: a Time Machine/Finder backup, the FileVault recovery key written down, and a second way
into the Mac (another Mac or iPhone for email). Have `guard/scripts/pax-uninstall-emergency.sh` handy
(README "Remove Pax by hand").

**macOS 12 Monterey:** support is new in v0.8.20 and not yet tried on a real Monterey Mac. Its own checklist is in [MONTEREY.md](MONTEREY.md).

## Mac (Apple silicon; Intel too if you have one)

1. **Install**: open `Pax-0.8.2.dmg` from the CI artifact, drag to Applications, right-click › Open
   (ad-hoc signed, not notarised). Setup: This Mac › choose blocks › 24 hours wait › Lock it in.
2. **Preflight**: wrong password is refused; a second admin is flagged; an MDM-enrolled Mac shows a warning,
   not a block.
3. **Local escrow**: after setup you are a Standard user; `paxadmin` exists; `sudo ls /Library/PaxGuard/escrow`
   is impossible from your account; Home shows "Protected" with no server configured.
4. **pax-guard**: `sudo launchctl print system/org.paxpeace.pax-guard` (as paxadmin) shows it running;
   `ls -l /var/run/pax-guard.sock` is `srw-rw-rw-`; Home's filter line says "Filtering through CleanBrowsing".
5. **DNS forwarder**: System Settings › Network › DNS shows `127.0.0.1` on Wi-Fi and Ethernet;
   `dig @127.0.0.1 restricted-check.paxpeace.com` → `0.0.0.0` (Pax's test name on the restricted list;
   `python3 common/pax_restricted.py --sample` prints a real restricted site too); `dig @127.0.0.1 ssstik.io` →
   `0.0.0.0` (media converters, v0.8.1); `dig @127.0.0.1 example.com` → a real address;
   `dig @1.1.1.1 example.com` times out (pf blocks plain DNS); a DoH browser setting doesn't bypass it.
   Turn Wi-Fi off/on and switch networks: DNS stays on 127.0.0.1.
6. **Failover**: block `doh.cleanbrowsing.org` at your router (or pf as paxadmin) → Home says AdGuard
   Family (backup), sites still filtered; block both → sites don't open (SERVFAIL), never unfiltered.
7. **Blocked sites**: add a site → blocked at once; ask to remove it → 24 h countdown; cancel works.
   v0.8.1: ask for an exception for a restricted site (`--sample`) or `ssstik.io` → refused at once with
   "This site is in a category Pax always blocks, so it can't be allowed." (PAX-DNS-010), no countdown,
   no partner email; an exception for a VPN-list site (e.g. nordvpn.com) still gets the countdown.
8. **Partner email**: set a relay or SMTP transport and a partner; ask for removal → partner gets the email
   *before* the countdown appears; with the network off the request shows "telling your partner"
   (PAX-ESCROW-010) and starts once it's back.
9. **Removal**: after the wait, Request a change › reveal gives paxadmin's password; it works in
   System Settings › Users; partner gets "password revealed".
10. **Clock**: set the date forward a week while waiting → the countdown doesn't jump.
11. **Recovery-key rotation** (FileVault on): the old personal recovery key no longer validates
    (`fdesetup validaterecovery` as paxadmin); the new one is released only after the wait.
12. **Updates**: once a v0.8.1 tag exists, Settings › Updates › Update now installs it without an admin
    prompt; Pax restarts and stays protected. A tampered `pax-update.json` is ignored.
13. **Design T5 (Recovery)**: shut down, hold the power button › Options. Does the Recovery user picker list
    your **Standard** account? Does its password get you into Recovery (Terminal, Disk Utility, Startup
    Security)? Does "Forgot all passwords?" accept the **old** recovery key after rotation (it should not)?
    Write down exactly what you see; this decides the next step of recovery-lock/DESIGN.md.
14. **Intel only**: the firmware password is set (`firmwarepasswd -check`), escrowed, and released after
    the wait.
15. **Emergency removal script** works from paxadmin and restores DNS settings.

### v0.8.6: no Command Line Tools on the Mac path

16. **Fresh Mac, no Command Line Tools**: on a Mac where `xcode-select -p` fails (or after
    `sudo rm -rf /Library/Developer/CommandLineTools` on a test Mac), install from the notarised DMG and run
    *Protect this Mac*. No "install developer tools" prompt appears at any point (set-up, escrow deposit,
    the first check, Home, Settings, Request a change, removal). As paxadmin:
    `sudo cat /Library/LaunchDaemons/org.paxpeace.pax-guard.plist` shows `/bin/sh
    /Library/PaxGuard/bin/pax-guard-launch.sh run`; `ps -axo pid,command | grep pax_guard` shows
    `/Library/PaxGuard/runtime/bin/python3.12 -I -B /Library/PaxGuard/bin/pax_guard.py run`;
    `sudo ls -l /Library/PaxGuard/runtime` is root:wheel and not group/other-writable;
    `codesign -dv /Library/PaxGuard/runtime/bin/python3.12` shows `TeamIdentifier=Z94GSK7JA8`;
    `ls /Library/PaxGuard/runtime/lib/python3.12/site-packages` is empty or missing (pax-guard's copy has
    no iPhone packages). `/Library/PaxGuard/runtime/bin/python3.12 -I -B /Library/PaxGuard/bin/pax_guard.py ask
    '{"cmd":"status"}'` shows `"runtime": {... "on_runtime": true ...}`.
17. **Partner email and updates over TLS on the runtime**: with SMTP or the relay set, a removal request
    still emails the partner first (the runtime trusts macOS's `/etc/ssl/cert.pem`); Home's filter line
    still says CleanBrowsing (DoH works).
18. **Tamper check**: as paxadmin, append a line to
    `/Library/PaxGuard/runtime/lib/python3.12/json/__init__.py`, then wait up to 10 minutes (or
    restart pax-guard): Home shows a tamper event `changed:runtime`, the log says it was rebuilt from
    Pax.app, and the file is back to normal. Repeat after moving `/Applications/Pax.app` away: the event
    says it couldn't be repaired, and `cat /Library/PaxGuard/state/runtime-starts` shows `3` (the launcher
    now uses `/usr/bin/python3` if the tools are there, else the runtime). Put Pax.app back.
19. **Upgrade from 0.8.5 without a gap**: on a Mac protected with 0.8.5 (pax-guard on `/usr/bin/python3`),
    let the forced update to 0.8.6 run (Settings › Updates › Update now). Keep a browser open and run
    `dig @127.0.0.1 restricted-check.paxpeace.com` in a loop: it never returns a real address (a few
    seconds of no answer during the restart are expected). Afterwards the plist uses the launcher and
    `ps` shows the runtime (step 16). `grep -E "switching pax-guard|stays on" /var/log/pax-guard.log`
    shows the switch. If the runtime ever fails its check, the log says "stays on /usr/bin/python3" and
    protection carries on there.
20. **Update mirror**: after the 0.8.6 tag, block `github.com` and `objects.githubusercontent.com` at the
    router (or with pf as paxadmin), then Update now on a 0.8.6 Mac when 0.8.7 is out: it installs from
    the jsDelivr parts. `/var/log/pax-guard.log` never mentions a 403.

### v0.8.6: YouTube Restricted Mode switch

21. **Default on**: `https://www.youtube.com/` shows the Restricted Mode banner in Safari, Chrome and
    Firefox; `dig @127.0.0.1 www.youtube.com` returns a CNAME to `restrict.youtube.com`.
22. **Off**: Home › This Mac › YouTube Restricted Mode off (0.8.12 only: under Safer social media ›
    Advanced). Within a few seconds (reload the page) the
    banner is gone in Safari and Firefox; `dig @127.0.0.1 www.youtube.com` returns ordinary Google
    addresses. On a Mac set up with 0.8.6, Chrome/Edge/Brave also drop it (an older Pax profile still
    pins `ForceYouTubeRestrict` in those three until Pax is set up again). Google and Bing still force
    SafeSearch (`dig @127.0.0.1 www.google.com` → `forcesafesearch.google.com`), a restricted site is
    still blocked, and no partner email is sent. The tamper list in the app shows
    `setting:youtube_restricted`.
23. **On again** is immediate too. Switch it off, then Update now (or reinstall the same version): it stays
    off. Block `doh.cleanbrowsing.org` while it's off: YouTube comes back *restricted* through AdGuard
    Family, never unfiltered.

### v0.8.10: other administrator accounts (a rented Mac's rmsvc)

Best on a fresh rented cloud Mac (Rent a Mac / SimpleMDM, which ships an `rmsvc` admin) or any Mac with a
second admin account. Before: Protect this Mac stopped with PAX-MAC-003 "There are other administrator
accounts (rmsvc)".

1. Protect this Mac as usual. After "Protect my Mac" the check screen lists **Also make these standard
   accounts: rmsvc** (ticked) with one button. On an MDM-enrolled Mac there's also an info line that the
   management server could still change accounts or undo Pax. No System Settings, no Terminal.
2. Untick it: the button stays disabled with a line saying why. Tick it again and continue.
3. When it finishes: `dseditgroup -o checkmember -m rmsvc admin` says "no …", the same for your account;
   paxadmin is the only admin. Pax's tamper log (Home › details) shows `accounts:made_standard` within a
   minute. `sudo plutil -p /Library/PaxGuard/config.json` lists `demoted_admins`.
4. Re-promote rmsvc as paxadmin (or via the provider): within about a minute pax-guard makes it standard
   again, logs `admin:made_standard_again` and shows a notification.
5. Failure path (optional): make the demotion fail (e.g. a name dseditgroup refuses). Set-up stops with
   PAX-MAC-003, says Pax undid every step, and every account is an admin again, yours included.
6. Remove Pax properly after the wait: rmsvc and your account are administrators again, paxadmin gone.
   The emergency uninstaller (`pax-uninstall-emergency.sh --user <you>`) also restores rmsvc.
7. Test mode still works as before: `defaults write org.paxmobile.pax pax.testing.allowExtraAdmins -bool
   true` leaves rmsvc an admin, with the test-mode warning.

### v0.8.33: install and update apps as the Standard user (docs/APP_INSTALLS.md)

On a protected Mac, logged in as the everyday (Standard) account. Watch `sudo tail -f /var/log/pax-guard.log`
from another admin session if you have one, else read `/Library/PaxGuard/state/installs.json` after the
turn-off wait.

1. **New app**: download a notarised .dmg (Firefox, VS Code, Rectangle). Settings › Updates › Install or
   update an app › drop the .dmg. "Copying… / Opening the disk image… / Checking the app… / Installing…",
   then "<App> <version> is installed in Applications." No password prompt. `ls -le@ /Applications/<App>.app`:
   owner root, group admin, not group/other-writable, no `com.apple.quarantine`. The app opens normally.
   The disk image isn't left mounted (`hdiutil info`), `/Library/PaxGuard/installs` is empty.
2. **Drop an .app** (from a mounted image in /Volumes, and from Downloads): same result.
3. **Update**: install an older notarised version of an app (e.g. from the developer's archive), then drop the
   newer one: "<App> is updated to <version>." The folder name is kept. With the app open: "Quit the app
   first." (PAX-MAC-026). Dropping the older one again: PAX-MAC-027.
4. **Different developer**: an app with the same bundle ID signed by another team (build one with your own
   Developer ID): PAX-MAC-022, the installed copy untouched.
5. **Refusals**: AnyDesk or TeamViewer .dmg → "Pax doesn't install remote-desktop tools: …" (PAX-MAC-021);
   Tailscale, Opera, a VPN app → PAX-MAC-021; an unsigned or ad-hoc app (e.g. one you built with `swift
   build`) → PAX-MAC-019; a Developer ID but un-notarised app → PAX-MAC-020; a Developer ID .pkg
   (Zoom, Office) → PAX-MAC-024; Pax.app or an Apple app → PAX-MAC-023. Nothing appears in /Applications.
6. **Apple package**: an Apple-signed .pkg (e.g. a Command Line Tools or ProVideo Formats .pkg from
   developer.apple.com, `pkgutil --check-signature` shows "signed Apple Software") installs.
7. **Two apps in one image** (any suite .dmg): Pax asks which; choosing one installs only that one.
8. **Licence .dmg** (one that shows an agreement when double-clicked): installs without hanging.
9. **Updates the apps downloaded**: in a Sparkle app (e.g. one with "Check for Updates…") and an Electron
   app (Slack, Discord) let the app download its update and cancel its administrator prompt. Open the
   sheet: does "Updates ready to install" list it? Install → updated. Note which apps leave an unpacked copy.
10. **Apple software updates**: Check for updates lists what `softwareupdate --list` shows. Install a Safari
   or security update: installs, no restart. A macOS point update on Apple silicon: note whether it installs
   or shows PAX-UPDATE-011 ("macOS wants an administrator"); either way the Mac doesn't restart by itself.
11. **Abuse**: from Terminal as the Standard user, `python3 /Library/PaxGuard/bin/pax_guard.py ask
   '{"cmd":"installs.start","path":"/System/Applications/Chess.app"}'`, a path with `..`, a symlink to an app,
   `/Volumes/Macintosh HD/...`: all PAX-MAC-018. Swap the .app in Downloads for another app while "Copying…"
   shows: the app that was copied is what's checked and installed.
12. Restart pax-guard mid-install (`sudo launchctl kickstart -k system/org.paxpeace.pax-guard` from an admin):
   no image left mounted, staging empty after it comes back, nothing half-installed in /Applications.
13. **Home card + notification**: with a Sparkle/Electron update downloaded (step 9), open Pax: Home shows
   "App update ready: <App> <version>" with **Update**, and one notification "<App> has an update ready.
   Pax can install it for you." (allow notifications when macOS asks). Click it with Pax quit: Pax opens on
   "Update <App>?". Quit and reopen Pax, wait 30 minutes: no second notification for the same version.
   After updating, the card goes.
14. **Open With / Dock / window**: right-click a .dmg in Downloads › Open With: Pax is listed but the .dmg
   still opens in DiskImageMounter by double-click (Pax isn't the default). Open With › Pax, a drop on the
   Dock icon, and a drop on Pax's window each show "Install <App>?" (or "Update <App>?" when it's in
   Applications) once, with one button, and no extra Pax window opens. Repeat with Pax quit first.

### v0.8.34: pointing at Pax for installs, trusted packages, open at login (released in 0.8.34)

On a protected Mac, signed in as the Standard user, Pax open (docs/APP_INSTALLS.md "v0.8.34"):
1. **Disk image prompt**: download a notarised app's .dmg (e.g. Firefox) and open it. Pax comes forward
   with "Install Firefox?" once. Cancel; eject and re-open the same .dmg: no second prompt. Install from the
   sheet: installed. A newer version's .dmg of an installed app shows "Update <App>?"; the same version
   shows nothing.
2. Quit Pax, mount a .dmg, open Pax: the prompt shows once at launch. A .dmg with two apps: the sheet asks
   which one. Pax's own Pax.dmg, a USB stick with an app on it, a network share and a Time Machine disk:
   no prompt. Log in as an administrator (or an unprotected Mac): no prompt.
3. **Panel beside the admin dialog**: drag an app from a mounted .dmg to Applications in Finder. When
   "Finder wants to copy … Enter an administrator's name and password" appears, a small Pax panel shows
   beside it (not over it): "Installing or updating an app?" / "Pax can do it for you." [Not now] [Open Pax].
   The dialog keeps focus (you can still type in it); the panel never touches it. Cancel the dialog: the
   panel goes. Within 2 minutes, try again: no panel. After 2 minutes: the panel shows again.
4. **Open Pax** from the panel: with the .dmg still mounted → "Install <App>?"; with nothing waiting →
   Settings › Updates with the "Install or update an app" sheet open. **Not now** just closes it.
5. Trigger an admin dialog from System Settings (e.g. unlock a pane) or Keychain Access: no panel. A
   third-party updater's admin prompt (an app that updates itself and asks for an administrator): panel.
6. **Permission check**: System Settings › Privacy & Security › Screen & System Audio Recording: Pax is not
   listed and was never asked for. Run step 3 on macOS 12, 14, 15 and 26 and note whether the panel shows
   (on 26 it relies on the owner pid when owner names are hidden).
7. **Trusted packages**: Microsoft Edge or Office .pkg, Google Chrome .pkg (enterprise), Adobe Acrobat
   Reader .pkg, Zoom .pkg: Open With › Pax (or drop on Pax) → "Install <App>?" → installs with no wait, no
   notification about a change. For each note: installed or which PAX-MAC-032 reason (a check that trips on
   a legitimate package needs a decision, not a loosened rule). Check `pkgutil --expand-full` works on
   macOS 12.
8. A Developer ID package from another developer (e.g. a VPN client or any unlisted vendor) → PAX-MAC-024
   "Installer packages wait like turning Pax off". Microsoft's Windows App / Remote Desktop .pkg and Google's
   Chrome Remote Desktop host .pkg → refused (remote desktop). Microsoft Defender .pkg → refused (system /
   network extensions).
9. **Fail closed** (test Mac only, from an admin account, with a trusted person set): simulate a package
   breaking protection, e.g. while a trusted .pkg installs, as admin edit `/etc/hosts` to drop the Pax block.
   Expect PAX-MAC-033 on the sheet, the Pax block back in `/etc/hosts`, a notification, an email to the
   trusted person, `install:pkg_check_failed` in the tamper log, and every later third-party .pkg →
   PAX-MAC-024 (fast path off; `/Library/PaxGuard/state/pkg-fastpath.json` has `"off": true`).
10. **Open at login** (docs/APP_INSTALLS.md "Pax opens at login"): after setting up (or updating to 0.8.34),
   `ls -l /Library/LaunchAgents/org.paxpeace.pax-login.plist` → `-rw-r--r-- root wheel`, `plutil -p` shows
   `/usr/bin/open -g -j -F -a /Applications/Pax.app --args --pax-login`, RunAtLoad, no KeepAlive. No Pax
   window appeared when it was written. macOS 13+: note the "Background Items Added" notice wording (should
   say Pax).
11. Log out and in (and restart): Pax is running (`pgrep -fl Pax.app`) with **no window shown** and focus
   left where it was; clicking the Dock icon shows the window. Repeat on macOS 12, 14, 15 and 26. With
   "Reopen windows when logging back in" ticked, note whether a window comes back (macOS's own restore).
12. With Pax running hidden, mount a .dmg with an app: "Install <App>?" comes forward. Quit Pax (⌘Q): it
   stays quit (no relaunch) until the next login.
13. **Tamper**: as admin `sudo rm /Library/LaunchAgents/org.paxpeace.pax-login.plist` → back within ~30 s,
   Settings › Advanced › Security notices: "Pax's open-at-login item was removed or switched off, and Pax put
   it back". As the Standard user `launchctl disable gui/$(id -u)/org.paxpeace.pax-login` → enabled again
   within ~1 min (`launchctl print-disabled gui/$(id -u)`). System Settings › General › Login Items › Allow in
   the Background: note whether a Standard user can switch Pax off without an administrator (if yes, record
   it; pax-guard can't see that switch).
14. Second account (fast user switching) and the Guest account: Pax starts hidden there too. An unprotected
   Mac (Pax installed, not set up): no agent file. Remove Pax: the file is gone.
15. **Reconnect after the app is deleted** (v0.8.34, GuardReconnect): on a protected Mac (key on this Mac),
   delete Pax.app and its preferences (`~/Library/Preferences/org.paxmobile.pax.plist`, e.g. with a cleaner
   app such as CleanMyMac), log out and in, reinstall Pax.app: Pax reopens on Home, protected, with the
   turn-off wait available — no set-up screen, no PAX-MAC-002. Same with the key on the Pax server: the
   set-up page says "Pax is still protecting this Mac. Open the Pax account you set it up with, or contact
   hello@paxpeace.com." and never offers set-up.

### v0.8.35: Pax opens for installs when it isn't running, Pax.app self-heal, same-team apps

Use a protected Mac with a **Standard** everyday account. Before each step make sure Pax is **not running**
(`pgrep -x Pax` prints nothing; quit with ⌘Q). Watch `/var/log/pax-guard.log`.

16. **Agent**: `ls -l /Library/LaunchAgents/org.paxpeace.pax-installs.plist` → `-rw-r--r-- root wheel`;
   `plutil -p` shows `StartOnMount` true, Aqua, `/bin/sh -c …--pax-install-check`, no RunAtLoad/KeepAlive.
   `launchctl print gui/$(id -u)/org.paxpeace.pax-installs` works in the current session without logging out
   (pax-guard bootstraps it within ~1 min of first writing it).
17. **Mount a .dmg with an app** (e.g. Firefox, Swoop): within a couple of seconds Pax opens by itself on
   "Install <App>?" (or "Update <App>?"). No Pax window or Dock icon flashes first. Note the delay on macOS
   12, 14, 15, 26 and 27 (launchd's StartOnMount throttling may delay a second mount by ~10 s).
18. Mount a .dmg **without** an app (a documents image), plug in a USB stick with no apps, let Time Machine
   mount a snapshot: Pax is **not** started (`pgrep -x Pax` empty). Mount the same app .dmg again after
   dismissing the sheet: Pax may start but shows nothing (already offered for that disk/app/version), and
   stays out of sight (no window, no Dock icon). Then open Pax from Applications: it appears normally with a
   Dock icon.
19. **Finder drag to Applications** (Ruben's case): with Pax not running, drag an app from a mounted .dmg
   to Applications in Finder. When macOS asks for an administrator, Pax appears within ~2–4 s: the floating
   "Installing or updating an app?" / "Pax can do it for you." panel beside the dialog (the dialog keeps
   focus). "Open Pax" → "Install <App>?" for that disk. Also drag an app that was unzipped into Downloads (no
   disk image): panel → Open Pax → Settings › Updates › Install or update an app. Log line: `opened Pax for
   an install (auth)`.
20. **Rate limit / no loops**: cancel the dialog, quit Pax, trigger the dialog again within 30 s: Pax is not
   started again until 30 s have passed. Leave a dialog open and quit Pax: Pax is not relaunched for that same
   dialog. Unlock a System Settings pane with Pax not running: Pax may start; no install panel shows (not an
   install context). From 0.8.36 the calm privacy note shows instead (v0.8.36 step 28).
21. **App updaters**: an app using Sparkle (e.g. an older version of a Sparkle-updated app) or Squirrel
   (an Electron app: Slack, Discord) runs its updater while Pax isn't running → Pax starts hidden, posts
   "<App> has an update ready" and shows the Home card. An update already downloaded to
   `~/Library/Caches/…/org.sparkle-project.Sparkle` or `*.ShipIt` is noticed within ~10 min even with no
   updater running (once per app and version).
22. **Administrators and other sessions**: log in as an administrator: mounting a .dmg or an admin dialog
   never starts Pax. Fast user switching: only the console user's session is used.
23. **Tamper**: as admin `sudo rm /Library/LaunchAgents/org.paxpeace.pax-installs.plist` → back within ~30 s,
   Security notices "Pax's install helper was removed or switched off, and Pax put it back" (`PAX-GUARD-017`).
   As the Standard user `launchctl disable gui/$(id -u)/org.paxpeace.pax-installs` → enabled again within
   ~1 min; `launchctl bootout gui/$(id -u)/org.paxpeace.pax-installs` → loaded again within ~1 min. Remove
   Pax: the file is gone.
24. **Pax.app self-heal**: with Pax quit, delete `/Applications/Pax.app` (as admin, or with a cleaner app such
   as CleanMyMac). Within ~1–3 min (download time) Pax.app is back, same version, `codesign --verify --deep
   --strict` and `spctl -a -vv` pass (Team Z94GSK7JA8, Notarized Developer ID); a notification "Pax was removed
   from Applications, so Pax put it back."; Security notices "Pax was removed from Applications, and Pax put it
   back"; log `PAX-GUARD-018 … put back`. Offline: it keeps trying (5 min, doubling up to 1 h) and puts it back
   once online. Also replace Pax.app with another app renamed Pax.app, or break its signature (as admin, edit a
   file inside the bundle): put back within ~15 min. Check `ls -la /Applications` never shows Pax.app missing
   during the swap and no `.pax-restore` / `.Pax.app.pax-old` is left behind.
25. **Same-team apps** (Ruben's PAX-MAC-023 report): with Swoop (com.swoopkey.swoop, signed by Pax's Team ID,
   notarised) open its .dmg / Open With › Pax / drop on Pax → "Install Swoop?" installs it (no PAX-MAC-023); a
   newer Swoop updates it. A copy of Pax.app (any bundle named Pax.app, or bundle ID org.paxpeace.* /
   org.paxmobile.*) still gives PAX-MAC-023 "Pax doesn't change this app."

### v0.8.36: a calm note for System Settings' privacy administrator prompts

Use a protected Mac with a **Standard** everyday account (and, for step 31, an administrator account). Pax
only reads the window list (owner, pid, layer, bounds); it never asks for Screen Recording.

26. **Privacy permission, Pax running**: open an app that asks for a privacy permission (e.g. Swoop for
   Accessibility, or any app for Screen Recording / Input Monitoring / Full Disk Access). Follow macOS's
   "Open System Settings", switch the app on in Privacy & Security. When macOS shows "Privacy & Security is
   trying to modify your system settings" asking for an administrator, a small floating Pax panel appears
   beside it: "Swoop wants a privacy permission." (when Pax can tell) / "Changing a privacy setting needs an
   administrator." / "On this Mac, ask someone you trust to type their password." [OK]. The dialog keeps
   focus (typing goes to it); OK closes the panel; the panel also closes when the dialog goes. No "Open Pax",
   no install panel. Try Accessibility, Full Disk Access, Input Monitoring and Screen Recording on macOS 12
   (System Preferences), 13, 14, 15, 26 and 27; note any version where nothing shows.
27. **Naming**: open Firefox, then a second app (e.g. Swoop) that asks for a permission → the panel names
   the second app. With no third-party app opened or used in the last 5 minutes (go straight to System
   Settings › Privacy & Security and switch on an existing entry) → no app line, just the two sentences.
   Quit the app before switching it on → no app line. Note any case where it names the wrong app.
28. **Pax not running**: quit Pax (⌘Q), then repeat step 26. pax-guard starts Pax (log `opened Pax for an
   install (auth)`, at most every 30 s) and the privacy panel appears, **not** "Installing or updating an
   app?". Also on macOS 26 (owner names hidden without Screen Recording).
29. **Rate limit / once per dialog**: cancel the dialog and switch the permission on again within 2 minutes:
   no second panel until 2 minutes have passed. Leaving one dialog up never shows the panel twice.
30. **Other System Settings prompts** (Users & Groups, Network, Date & Time unlock): the same calm panel
   appears (Pax can't see which pane asked; the wording still says "a privacy setting"). Record whether that
   reads acceptably; nothing else happens.
31. **Unchanged**: as the administrator, steps 26–28 show nothing. As the Standard user, Finder drag to
   Applications and a third-party updater still show "Installing or updating an app?" with Open Pax (v0.8.34
   / v0.8.35 steps); Installer.app (.pkg) and Keychain Access dialogs still show nothing. Nothing in Privacy &
   Security changes because of Pax (`tccutil` is never run; the permission stays off after Cancel).

### v0.8.36: faster browsing (DNS)

Use a protected Mac on a normal home connection, Pax's own filter on (Settings › Advanced: filter "Pax";
extra family layer off unless a step says so). `dig` ships with macOS. Write down every number.

32. **Speed, before/after**: on 0.8.35 first, then on 0.8.36, open a Terminal and run
    `for n in www.bbc.co.uk www.theguardian.com github.com www.amazon.co.uk www.apple.com; do dig @127.0.0.1 $n | grep 'Query time'; done`
    twice in a row (2nd run = cache), wait 30 seconds, run it again (Quad9 has closed the idle connection on
    0.8.35; 0.8.36 keeps it warm for 2 minutes after the last lookup). Then browse 10 minutes of normal sites
    in Safari and Chrome and note whether pages feel slower than with Pax switched off.
33. **Revisit**: visit five news sites, wait 30-60 minutes (most answers expire), visit them again: on 0.8.36
    the revisit should start loading at once (an expired *allowed* answer is used once with a 30 s TTL while a
    fresh one is fetched). `/Library/PaxGuard/runtime/bin/python3.12 /Library/PaxGuard/bin/pax_guard.py ask
    '{"cmd":"dns.status"}' | python3 -m json.tool | grep -E 'stale_served|prefetched|hedged|latency_ms|handshakes'`
    shows the counts and each upstream's usual answer time (`via_curl` should be false everywhere).
34. **Protection unchanged**: a known restricted test site and a site on your Blocked sites still answer
    `0.0.0.0` (`dig @127.0.0.1 <name> +short`), immediately and after waiting 30-60 minutes; add a site to
    Blocked sites and `dig` it straight away: `0.0.0.0` at once (the cache never answers for a blocked name).
    `dig @127.0.0.1 www.google.com` still CNAMEs to forcesafesearch.google.com and `www.youtube.com` to
    restrict(moderate).youtube.com (unless the YouTube switch is off). Turn the extra family layer on: lookups
    still work (slower is fine), restricted names still blocked.
35. **Sleep and network change**: browse, close the lid for 10 minutes, open it and load a page at once: it
    should load within about half a second of normal (0.8.35 could hang ~2.5 s per name on a dead kept-alive
    connection). Switch Wi-Fi network (or tether to a phone) and load a page: same. `log show --last 5m
    --predicate 'process == "Python"' | grep -i "network change"` shows the change.
36. **Quad9 blocked**: as an administrator, `sudo pfctl -a com.apple/250.org.paxpeace.pax -sr` to see the
    rules, then temporarily block 9.9.9.9 and 149.112.112.112 port 853 in a second test anchor (or unplug
    the router's upstream for Quad9 if you can). Pages should still load with about 0.3-0.5 s extra on the
    first lookup (Cloudflare's security resolver takes over), never unfiltered: restricted names still
    `0.0.0.0`. Remove the test rule.
37. **CPU**: Activity Monitor › CPU, filter "Python" (pax-guard): idle Mac, should stay near 0 % with short
    blips every 30 s (0.8.35 used ~1-2 s of CPU every 30 s rebuilding its /etc/hosts list). Note the value.
    Optional: `python3 tools/dns-bench.py browse` from a checkout on the same Mac (needs no root; it runs its
    own copy of the forwarder on a high port) and keep the JSON.

### v0.8.37: the iPhone comes back after Pax for Mac is reinstalled

Use a Mac and an iPhone (iOS 27 if you can; iOS 17-26 too) that Pax for Mac already protects with the key on
the Pax server, plus a second Pax account (another email) for step 43. Nothing here may remove or weaken the
phone's protection: if anything offers to erase, remove or "set up again" a protected phone, that's a fail.

38. **List comes back**: note the phone's Support ID on its Home. Quit Pax, drag Pax.app to the Bin and
    delete its preferences (`defaults delete org.paxpeace.Pax` or a cleaner app), install the 0.8.37 DMG and
    open it. If the Mac's account token survived (Keychain), the phone appears in the sidebar within a few
    seconds with its real status (Protected / turn-off wait / Turned off) and the same Support ID. If the
    token is gone too, use any sign-in (the Mac's own turn-off wait step or Settings) with the same email
    and code: the phone appears after that. Turned-off phones and App Store app phones don't appear.
39. **Usual settings**: on the restored phone's Home: Status, *Refresh status*, Blocked sites (add one:
    blocked on the phone at once), Apps reads "Chosen at set-up · kept on the phone", **Request a change /
    turn-off wait** (start it, check the partner email, cancel it), *In an emergency*, verified support
    release switch and Support ID. All behave as on a phone this Mac set up itself.
40. **Plug in, recognised**: plug the phone in, unlock, Trust if asked, sidebar › *Add iPhone or iPad* ›
    *Use this iPhone*. Within a few seconds: "This iPhone is already protected by Pax" / "Nothing on it was
    changed. It's back on Home with its usual settings." and *Open <name>*. No back-up, restore, restart,
    erase or Find My step runs; Settings › General › VPN & Device Management on the phone still shows the one
    Pax profile; the account (Pax server) has **no new device** (no new Support ID, no partner email).
    Rename the phone first (Settings › General › About › Name) and repeat: still recognised (by the profile,
    not the name), and Home shows the new name.
41. **Old failed attempts**: on an account that has an extra same-named set-up from a 0.8.36 retry (Ruben's
    case: "Already supervised… PAX-IOS-010"), before plugging in Home shows "There's more than one <name> on
    your account…". After step 40 the extra one says "This set-up isn't on the <name> that was plugged in…"
    with *Remove from list*; removing it hides it on this Mac only (the server still lists it, nothing is
    turned off, no email) and it doesn't come back after a relaunch.
42. **Not signed in**: on a Mac with no Pax account (fresh user account, or remove the Keychain item
    "Pax" for api.paxpeace.com) plug the protected phone in › *Use this iPhone*: "This iPhone is already
    protected by Pax" / "Sign in with the Pax account you set it up with…", an email field and *Send code*.
    Sign in with the right account: the screen changes to the recognised one (step 40).
43. **Another account**: signed in to the second account, plug the phone in › *Use this iPhone*: "This
    iPhone is protected by Pax with another account" / "Its protection stays on…" and only *Done*. No
    erase, no set-up, no error card, nothing new on either account.
44. **Never a second install**: if the phone can't be read at *Use this iPhone* (tap *Don't Trust* the first
    time, then Trust when Keep my data asks), carry on to *Lock it in* › *Protect*: the run reaches "Already
    supervised", then stops calmly with the recognised screen (PAX-IOS-015 in Copy details) **before** the
    password step: the server shows no new device.
45. **Supervised, no Pax on it**: a phone that Pax turned off and whose Pax profile was removed (still
    supervised by Pax's old key): *Use this iPhone* goes on to set-up as normal; *Lock it in* stops after
    "Already supervised" with PAX-IOS-013 ("This iPhone is managed by an earlier set-up…"), no raw
    "ProfileError"/"DMCFatalError" text anywhere (Details included), no new device on the server, and *Erase
    and set up fresh instead* is offered. Clean set-up then works as before.
46. **New set-ups unchanged**: an iPhone Pax never touched sets up exactly as in 0.8.36 (Keep my data on iOS
    27 and on 17-26, and Clean). Afterwards, delete the app's preferences again and relaunch: the phone comes
    straight back (its record is now linked to its server device at set-up).

### v0.8.38: "Not confirmed" until the phone is plugged in

47. **Not confirmed, then matched**: on Ruben's account (one real "RDN" plus the 0.8.36 leftovers), delete
    the app's preferences as in step 38 and open the 0.8.38 DMG. Every "RDN" in the sidebar reads *Not
    confirmed* (grey dot), none reads *Protected*; each Home says "Not confirmed" / "There's more than one RDN
    on your account. Plug it in and choose Add iPhone or iPad to check which one it is. Nothing will be
    installed again." The Turn off card is still there on each (turn-off wait, *In an emergency*, Device
    details › Status "Not confirmed"); nothing offers removal of protection. Plug the real phone in › *Add
    iPhone or iPad* › *Use this iPhone* › recognised (step 40) › *Open RDN*: that one now shows its real status
    (*Protected*, or the turn-off wait / trial day if running) in the sidebar and on Home. The other two stay
    *Not confirmed* with "This set-up isn't on the RDN that was plugged in…" and *Remove from list* (hides on
    this Mac only; relaunch: still hidden; the real one stays *Protected*). Start a turn-off wait on the real
    phone and cancel it: the wait shows and works as before. On an account with exactly one USB-set-up phone
    that is checking in, the restored phone shows *Protected* straight away without plugging in.

### v0.8.39: a set-up that stops part-way never leaves Pax's background protection behind (T0031)

Use a spare admin account or a test Mac (it needs set-ups that fail on purpose). Keep Terminal open as
another administrator to look, not to fix: `sudo launchctl print system/org.paxpeace.pax-guard`,
`ls /Library/PaxGuard /Library/LaunchDaemons/org.paxpeace.pax-guard.plist`, `grep -c "BEGIN PAX" /etc/hosts`,
`dscl . -read /Users/paxadmin`, `sudo profiles show -type configuration | grep paxpeace`.

48. **Installer fails after starting the guard**: start *Protect my Mac*; while "Starting Pax's background
    protection…" shows, make the daemon fail its last check (e.g. `sudo launchctl bootout
    system/org.paxpeace.pax-guard` in the 2 seconds after it loads, so the script ends with PAX-GUARD-005).
    Expected: the error card (PAX-GUARD-005), the account is still an administrator, and none of these are
    left: the daemon, the plist, /Library/PaxGuard, the hosts block, paxadmin, the Pax profile. *Copy
    details* shows the installer's "partial install undone" line.
49. **Undo can't finish**: repeat 48 but make the removal fail (e.g. `sudo chflags schg
    /Library/LaunchDaemons/org.paxpeace.pax-guard.plist` from Terminal while the progress bar runs; undo it
    afterwards with `sudo chflags noschg …`). Expected: PAX-MAC-034 "Set-up stopped part-way, and Pax's
    background protection is still on this Mac." with *Copy details* listing what was left and the
    uninstaller's exit status. Nothing is silent.
50. **Set-up didn't finish**: leave the Mac as 49 left it (or reproduce T0031 on 0.8.37: admin account, no
    paxadmin, no Pax profile, pax-guard running, key on the Pax server). Delete the app's preferences
    (`defaults delete org.paxpeace.Pax`), open the 0.8.39 DMG, choose *This Mac*. Expected: "Set-up didn't
    finish" / "Pax started setting up this Mac but didn't finish, so this Mac isn't protected yet. Your
    account can still make changes." with one button, *Finish set-up*, and never "Pax is still protecting
    this Mac". *Finish set-up* opens the normal set-up; it completes and replaces the leftover guard
    (`launchctl print` shows the new version; one hosts block; Home *Protected*). No screen offers removal.
51. **Real protection unchanged (v0.8.34 cleaner-app case)**: on a Mac Pax protects with the key on the Pax
    server (everyday account Standard), delete Pax.app and its preferences, reinstall: still "Pax is still
    protecting this Mac. Open the Pax account you set it up with, or contact hello@paxpeace.com." and no
    set-up. With the key on this Mac: reconnects to Home as before. Check that `system_profiler
    SPConfigurationProfileDataType` run as the Standard user lists the Pax profile (if it doesn't, the
    unfinished state still can't show, because the account isn't an administrator, but note it for support).

### v0.8.39: "ChatGPT and OpenAI" after the turn-off wait (Mac only)

Use a test account with a short wait (test server `PAX_MIN_WAIT_SECONDS`), a trusted person's inbox, and both
a Mac with its own key and one with the key on the Pax server.

52. **Blocked by default**: chatgpt.com, chat.openai.com, platform.openai.com, cdn.oaistatic.com don't open in
    Safari, Chrome, Firefox (DNS + hosts); the ChatGPT app (`com.openai.chat`) is quarantined; Settings ›
    Advanced › *ChatGPT and OpenAI* reads *Blocked* with "Pax blocks ChatGPT and OpenAI because their agent mode
    is a browser inside a browser that Pax can't filter." Installing ChatGPT through Pax is refused.
53. **Ask**: *Allow after my turn-off wait* › "Allow ChatGPT and OpenAI?" › *Start my wait*. The trusted
    person gets "… asked to allow ChatGPT and OpenAI on their Mac …" before the countdown shows ("Allowed in
    …"). Turn the network off first and try again: nothing starts (PAX-ESCROW-010), Pax keeps trying. During
    the wait nothing opens. *I've changed my mind* cancels it.
54. **After the wait**: Settings reads *Allowed* ("Allowed on this Mac. Everything else Pax always blocks stays
    blocked."). ChatGPT and openai.com open in Safari and, on a Mac set up with 0.8.39, in Chrome and Firefox
    too (a Mac set up earlier keeps them blocked in Chrome/Edge/Brave/Firefox; note it). The ChatGPT app can be
    installed through Pax and isn't quarantined. Still blocked: manus.im, ChatGPT Atlas, every other
    always-blocked site; an exception for manus.im still says "This site is in a category Pax always blocks…".
55. **Block again**: *Block again*: chatgpt.com stops resolving straight away (after the browser's own cache,
    at most a minute), the hosts block has the names again, the ChatGPT app is quarantined on the next sweep.
56. **Blocked Sites route**: Blocked Sites › *Allow a site* › `chatgpt.com`: "ChatGPT and OpenAI will be allowed
    on this Mac in …" (one request, the same as 53; no PAX-DNS-010). Removing `openai.com` from Allowed blocks
    them again at once.
57. **Filter pack update**: with the exception on, trigger a filter pack check (Settings › Advanced › Filter
    lists): ChatGPT stays allowed; with it off, the pack can't allow it.
58. **iPhone/iPad unchanged**: on a phone on the same account, ChatGPT and openai.com stay blocked with the
    exception on (web filter, app block and Pax DNS).

### v0.8.40: an app with a damaged Info.plist doesn't break set-up or the checks (T0031)

On a test Mac, as the everyday user, make a fake app whose Info.plist is broken the same way as the report
("not well-formed (invalid token): line 19, column 0"), from Terminal:

```sh
mk() { mkdir -p "$1/Contents"; { echo '<?xml version="1.0" encoding="UTF-8"?>'; echo '<plist version="1.0">'
  for i in $(seq 3 18); do echo "<!-- line $i -->"; done; printf '\001<dict></dict>\n</plist>\n'; } > "$1/Contents/Info.plist"; }
mk ~/Downloads/Broken.app; plutil -lint ~/Downloads/Broken.app/Contents/Info.plist   # must say it's invalid
```

59. **Set-up succeeds**: with `~/Downloads/Broken.app` in place, set Pax up on this Mac from the 0.8.40 DMG.
    Expected: set-up finishes (no PAX-GUARD-004), Home *Protected*. `grep -c "PAX-GUARD-019"
    /var/log/pax-guard.log` is 0: the app is just read as "bundle ID unknown", no step fails. Broken.app is
    left alone (it isn't a bypass app).
60. **Still checked by name**: `mk ~/Downloads/"Tor Browser.app"`. Within a minute it's moved to Pax's
    quarantine (gone from Downloads), exactly like a real Tor Browser.
61. **No ChatGPT exception for an unreadable app**: with *ChatGPT and OpenAI* allowed (52-54), `mk
    ~/Desktop/ChatGPT.app`. Expected: it's quarantined within a minute; the real ChatGPT app
    (`com.openai.chat`, readable Info.plist) in Applications stays.
62. **The daemon keeps every check running**: leave Broken.app in Downloads, connect any VPN from System
    Settings: it's disconnected within a minute. Remove the Pax profile in System Settings: the "profile is
    missing" alert still appears. (On 0.8.37-0.8.39 both were skipped forever.)
63. **Clean up**: `rm -rf ~/Downloads/Broken.app ~/Desktop/ChatGPT.app`. Nothing else changes.


## iPhone / iPad

0. (v0.8.6) Use a Mac that has **never had the old helper**: no `~/Library/Application Support/Pax/venv`,
   no Homebrew `idevicebackup2`, ideally no Command Line Tools, and `PAX_PYTHON` / `PAX_IDEVICEBACKUP2`
   unset, so the bundled helper is what runs. Install Pax from the notarised DMG. No Terminal step should
   be needed anywhere below. Test once on Apple silicon and, if possible, once on an Intel Mac.
   Run the iOS 27 phone first and an iOS 17–26 phone second: the restore now goes through
   pymobiledevice3 instead of `idevicebackup2` (same options). Check photos, messages and the Apple
   Account are all still there afterwards. If the restore fails, repeat with
   `PAX_IDEVICEBACKUP2=/opt/homebrew/bin/idevicebackup2` on a developer Mac to tell an engine problem
   from a method problem.
1. Plug in, set up through the app (Keep my data); the phone shows as supervised (Settings › General ›
   About › "This iPhone is supervised").
2. Profile installs silently (or by one tap without the supervision certificate).
3. DNS: Settings › General › VPN & Device Management › Pax shows the DNS profile; it is **CleanBrowsing
   Family over DoH, direct** (there's no forwarder on iOS). A restricted site (`python3 common/pax_restricted.py --sample`) fails in Safari and in another
   app's web view; `redd.it`/`imgur.io` media don't load.
4. The profile can't be removed without the removal password.
5. Request a change in the Mac app for the iPhone: countdown, partner email, cancel; after the wait the
   password is shown and removes the profile.
6. Finder backup still works (unless Strict pairing was chosen).
7. (v0.8.6) **YouTube Restricted Mode on the iPhone** is chosen in "Choose what to block" (its own switch
   again since 0.8.13) and fixed in the
   iPhone's locked profile (the supervision key is deleted after set-up, so Pax can't change the profile
   later). With it on (default): YouTube in Safari and the YouTube app show Restricted Mode. Set up a
   second phone with it off: YouTube is unrestricted, but Google SafeSearch is still forced, Reddit and
   a restricted site still don't load (the rest still goes through CleanBrowsing Family). Settings ›
   General › VPN & Device Management › Pax › DNS shows the same CleanBrowsing Family server either way.

### v0.8.8: Pax's own DNS filter on the iPhone

Before you start: `dns.paxpeace.com` must have both A records (167.233.42.17 and 89.167.17.42) and
`https://dns.paxpeace.com/health` must answer `"ok": true`. An iPhone set up before 0.8.8 keeps
CleanBrowsing directly: remove Pax from it first (removal password after the wait), then set it up again.

1. Check the old set-up first (why custom sites didn't block): Settings › General › VPN & Device
   Management shows **Pax** under Configuration Profile and "This iPhone is supervised and managed by …"
   at the top of Settings. Tap the profile: it lists DNS, Restrictions and **Content Filter**. Screen
   Time › Content & Privacy Restrictions › App Store, Media, Web & Games › Web Content shows "Limit Adult
   Websites" and can't be changed (managed). If the profile or the Content Filter line is missing, or the
   phone isn't supervised, the web filter never applied.
2. Set up with 0.8.8, default options (don't open Advanced). Add two of your own sites in "Choose what to
   block". After set-up, Settings › General › VPN & Device Management › Pax › DNS shows
   `https://dns.paxpeace.com/u/…/dns-query`.
3. Your sites don't open in Safari, Chrome or another app's web view, including `m.` and other subdomains.
4. On the Mac, Blocked sites: add a new site. Within about 10 seconds it no longer opens on the phone
   (no new profile). Ask to remove it: the partner gets an email first, the countdown starts, and the site
   stays blocked until the wait ends.
5. X app and x.com: posts load, images and videos don't. Bluesky the same. A Reddit image link
   (`i.redd.it`) and an Imgur image don't load.
6. YouTube with Restricted Mode on (default) shows Restricted Mode. On the Mac (or with
   `PUT /v1/dns/settings {"youtube_restricted": false}`) turn it off: YouTube is unrestricted within
   about a minute, Google SafeSearch stays on.
7. Failover: ask us to stop one server (or block one IP on your router). Browsing keeps working through
   the other. Note how long the first page takes after the switch.
8. Advanced › "Use CleanBrowsing directly" on a second test phone: DNS shows CleanBrowsing Family, and a
   site added later on the Mac does **not** reach that phone (expected).

### v0.8.9: blocked sites sync, and the 24-hour wait

Needs a Mac protected with 0.8.9 (its own key) and an iPhone set up from that Mac with 0.8.8 or later
(Pax's filter). Note the times.

1. Home on the Mac shows **Sync blocked sites across devices** switched on, with "Sites you add here are
   blocked on your iPhone and iPad within seconds". (If it says it joins "as soon as one is set up", the
   Mac isn't linked yet: set up the iPhone from this Mac, or open Home again once online.)
2. On the Mac, Blocked sites: add a site. It stops opening on the Mac at once and on the iPhone within
   about 15 seconds, in Safari and in another app.
3. Add a site from the iPhone side (Blocked sites with the iPhone selected). It stops opening on the Mac
   within about 15 seconds.
4. Remove a site from the Mac: your partner gets an email first, the countdown shows the Mac's own wait
   (or the account's if longer). Cancel it from the iPhone side: the countdown disappears on the Mac too.
   Remove it again and let the wait end: it opens again on both, not before.
5. Turn Wi-Fi off on the Mac. Add a site: blocked on the Mac at once. Try to remove one: Pax says it
   can't reach your account and nothing changes. Turn Wi-Fi on: the added site reaches the iPhone.
6. Switch sync off: nothing opens that was blocked. Add a site on the Mac: it doesn't reach the iPhone.
   Switch sync on: the iPhone gets it; nothing is unblocked anywhere. The tamper log shows both switches.
7. Wait time: in an iPhone set-up, the wait step offers **24 hours**, 72 hours and 7 days; choosing 24
   hours works (0.8.8 failed with PAX-ESCROW-002). Shortening a wait later waits out the current one and
   emails the partner.
8. A second Mac (protected with its own key): start "Protect an iPhone or iPad" there with the same email.
   At the wait step press **Send code**; the 6-digit code that arrives joins the same account (v0.8.32: the
   same step as a new account, no extra screen), and the first Mac's sites appear on the second Mac within
   about 15 seconds.

### v0.8.32: every new account checks its email with a code (Mac)

Use a Mac with no Pax account yet (Settings › Advanced shows no account), a fresh address you can read, and
a second address that already has a Pax account.

1. **Protect this Mac** (server key) → wait step: one email field, the button reads **Send code**, and the line
   under the field says Pax emails a 6-digit code. Type a fresh address and press Send code: the email "Your
   Pax code" arrives within a minute; the step now shows "We emailed a 6-digit code to …" and a code field.
   Nothing else on the screen changed and no new screen opened.
2. Paste the whole email text into the code field: only the 6 digits stay. Type one digit wrong and press
   Return: "That code isn't right or has expired. Check the newest email from Pax, or send a new code." in
   the step (no error card), and nothing is made.
3. **Resend code** is greyed out with a countdown for 30 seconds, then sends a new code; the old code no
   longer works, the new one does. Pressing it 5 times in an hour greys it out with "Resend code in … min".
4. Enter the right code and press Continue: set-up goes on to Lock it in as before. Settings › Advanced (or
   `GET /v1/accounts/me` with the token) shows the account with `email_verified: true`.
5. Change the email field after a code was sent: the code field disappears and the button reads Send code
   again.
6. Repeat 1–4 for **Protect an iPhone or iPad** with the address that already has an account: the code joins
   that account (its blocked sites appear; the holder gets "a new device signed in").
7. A Mac protected **with its own key**, no account yet: Settings › Accountability partner email › Add… →
   relay through Pax's server, your email in "Your email" → Save sends a code and keeps the sheet open with
   the code field; Save again with the code saves and closes it. A test partner email arrives.
8. An already set-up Mac (account token saved): updating to 0.8.32 changes nothing; no email step appears.
9. Pax 0.8.31 (old DMG) against a 0.8.32 server: the wait step's Continue shows PAX-ESCROW-005 "Pax's server
   said no to that request"; *Copy details* contains "can't make new accounts any more … paxpeace.com".
   With an address that already has an account it still gets the old "already has a Pax account" code step.
   `curl -X POST …/v1/accounts -H 'Content-Type: application/json' -d '{"email":"new@example.com"}'`: 410
   `app_update_required`, PAX-ESCROW-020.

### v0.8.13: X and Bluesky pictures and video always off

1. **Choose what to block** (Mac, then the iPhone set-up): a plain *YouTube Restricted Mode* switch and the
   notice "Pictures and video on X and Bluesky are always off. Posts stay readable." No X or Bluesky switch
   anywhere, Advanced included. The Mac lock-in summary says "Hide pictures and video on X and Bluesky."
2. After set-up: `pbs.twimg.com` and `cdn.bsky.app` don't resolve; x.com and bsky.app posts load as text.
   Home › This Mac shows the YouTube switch (instant, as in step 22) and the same notice.
3. Update a Mac set up with 0.8.12 with X pictures allowed: after pax-guard updates, `pbs.twimg.com` no
   longer resolves and `/Library/PaxGuard/log` has the one "always blocked now" line.
4. `curl -X PUT …/v1/dns/settings -d '{"x_media": false}'` with an account token: 422
   `media_always_blocked`, `pax_code` PAX-DNS-016, no email to the partner.
5. An exception request for `pbs.twimg.com` is refused at once (PAX-DNS-010).

### v0.8.12: Pax Max after set-up (Mac, key on this Mac)

1. Set up with Pax Max **off**. Firefox › Add-ons lists Pax Image Blur 0.6.0 (installed by policy); pictures
   load normally. `/etc/hosts` has `127.80.77.0 pax-max-off.guard.paxpeace.com` inside the Pax block.
2. Settings › Pax Max (v0.8.23: folded; click the arrow): the explanation and the "isn't perfect" note show. Turn it on: a confirmation explains it
   first; after OK the line is gone from `/etc/hosts` at once and a new Firefox tab blurs pictures until checked.
3. Turn it off: the confirmation says it takes effect after 1 hour. With a trusted person set, they get the
   email first and the countdown shows 60 minutes; the tamper list shows `setting:pax_max_off_requested`.
   "I've changed my mind" cancels (`setting:pax_max_off_cancelled`); Pax Max stays on.
4. Start it again and wait the hour: the line returns to `/etc/hosts`, new tabs no longer blur, Settings says
   "Pax Max is off", the tamper list shows `setting:pax_max`.
5. Wi-Fi off, then try to turn it off: PAX-GUARD-014 and nothing starts. Partner relay unreachable (with a
   partner set): PAX-ESCROW-010 and the hour doesn't start until they're told.
6. Moving the Mac's clock forward an hour doesn't end the wait early (network time must agree).

### v0.8.14: one Settings, device details on the device's page

1. The top bar has no gear. The sidebar shows the devices, then *Blocked Sites / Apps* and **Settings**
   (v0.8.21: no *Home* row; clicking a device opens its Home, and Settings has a *‹ Home* link).
2. Click *This Mac*: its page shows the status card, Request a change, the This Mac switches (ads, sync,
   YouTube Restricted Mode, the X/Bluesky notice, Pax Max line) and Blocked apps.
3. Click an iPhone/iPad: its page shows the status card, Request a change, then **Details**: Status, iOS,
   Set up by, Filter, one row "Images and video on X and Bluesky: Always blocked", YouTube Restricted Mode,
   "Your blocked apps: N apps" (click to see the names, wrapped), the set-up note, *Set up again* and
   *Remove from this list*. Nothing is cut off at the window's narrowest width.
4. Click *Settings*: Blocking, Turning Pax off, Accountability partner email, Updates (About folded inside),
   a closed *Pax Max* and a closed *Advanced* (where this Mac keeps its key, the server address). No device is highlighted in the sidebar.
5. Pax › Settings… (⌘,) opens that same screen in the main window (and reopens the window if it was closed).
   No separate Settings window appears.
6. On a Mac set up before 0.8.4, Home › This Mac says Chrome is using the extension list from set-up and
   names Momentum; pax-guard's status (`{"cmd":"status"}`) has `browser_rules.outdated: true`.
   Nothing about the profile changes.

### v0.8.15: verified support release

Use a test device and a test support key only (never redeem on a device you rely on).

1. Set up a test Mac: the wait step shows **Allow verified support release**, on, with one line under it.
   Settings › Turning Pax off shows the switch on and (v0.8.27) the **Support ID** (Copy works).
2. On a Mac set up with 0.8.14, after the update to 0.8.15: the switch is **off** (v0.8.27: so no Support ID shows).
3. Turn the switch off: it says off straight away. Turn it on: the partner gets an email first and Details
   says when it turns on (after the wait).
4. With the switch on, issue a code for the test Mac's Support ID (`tools/pax-support-release.py issue …`)
   and paste it in Request a change › In an emergency › I have a support code. The partner email arrives,
   then the Mac shows "Your wait is over" with Remove Pax. Using the same code again gives PAX-ESCROW-016;
   a code for another Support ID gives PAX-ESCROW-014; with the partner's mail path broken, PAX-ESCROW-018
   and nothing is released.
5. iPhone/iPad: Device details shows the switch, and (v0.8.27, switch on) the Turn off card shows the Support ID; In an emergency takes a code and
   shows the removal password after the partner email.
6. The tamper log (`{"cmd":"tamper.list"}`) shows `support_release_setting`, `support_code_refused` and
   `support_release_used` entries; no entry contains a code.

### v0.8.23: calmer Settings

1. Settings shows, top to bottom: Blocking (three switches, no lines under them), Turning Pax off, Accountability
   partner email, Updates, then *Pax Max* and *Advanced* as rows with an arrow, both closed. Nothing is cut off at
   the narrowest window width, light and dark.
2. Each *Details* opens on click and shows the explanations that used to be under each switch (Blocking: ads,
   sync state, YouTube, X/Bluesky line; Turning Pax off: wait, support release and its rule).
3. Every switch still works as before: ads, sync, YouTube, support release (off instant; on waits, partner told),
   Start my wait now (trial day), Update now, the family layer (Advanced).
4. Pax Max row says *Off* on a new set-up (it's off by default; the set-up switch starts off) and "Blurs pictures
   and video in Firefox. Other browsers aren't covered yet." Opening it shows the switch; on/off behave as in
   v0.8.12 above, and while the hour runs the row says *Turning off*.
5. Accountability partner email: with no one set it says "Not set" and *Add…*; with someone set, their email,
   "Told before any turn-off wait starts." and *Change…*. *Change…* opens a sheet with the rule, both emails and
   (under *How Pax sends the email*) the Pax server / own email choice. Changing or removing them still shows
   "Changing to … on …" (after the turn-off wait), on the card and in the sheet. With the relay down after a
   removal request, the card says "1 email waiting to send. Pax keeps trying."
6. Updates: "Version 0.8.27 · last checked …" and *Update now*; *About Pax* opens to the wordmark, principles,
   licence and site link.
7. Security notices: after a pax-guard update (a short backup episode in `{"cmd":"tamper.list"}` as
   `dns:fallback_on` / `dns:fallback_off`), Settings › Advanced and Home show no notice for it. Stop the filter
   for 10+ minutes (block the upstream): one line "Pax used its backup family filter for N minutes on …". No
   notice shows a code like `dns:fallback` or `changed:admins`; adding an admin shows "The list of
   administrators on this Mac changed (…)".

### v0.8.26: iPhone/iPad status from the server

1. With a protected iPhone, its Status card says "Protected" and, under it, "Checked just now" with a small
   *Refresh status* link. Click it: a brief spinner, then "Checked just now". Clicking again within 10 seconds
   does nothing.
2. Turn Pax off on the iPhone (trial day, or a finished turn-off wait with the password shown, or a support
   code). Within a refresh (switch away from Pax and back, open Home, or *Refresh status*) the card says
   "Turned off" and "Pax is off on <name>.", the sidebar says "Turned off", and *What's blocked* and *Turn off*
   are gone. *Remove from list* (prominent) and *Set up again* are on the card. *Remove from list* asks
   "Remove <name> from the list?" / "This removes it from the list on this Mac." and the phone leaves the
   sidebar. A second Mac on the same account no longer lists it either (server: device retired).
3. Leave a phone on Pax DNS switched off (or in flight mode) for 3 UTC days: "Not checking in", "It may have
   been reset or removed.", "Last seen …". Switch it on and use it: "Protected" again after a refresh.
4. Disconnect the Mac from the network and refresh: the last state stays, with "Last checked … · couldn't
   reach Pax just now". No error card.

### v0.8.27: Support ID next to the turn-off controls

1. On a Mac set up with *Allow verified support release* ticked: Settings › **Turning Pax off** shows
   "Support ID: XXXX-XXXX-XXXX-XXXX" under the switch, with *Copy* (paste it somewhere: it matches) and
   "Share this with Pax support if you can't turn Pax off the usual way." Settings › Advanced no longer shows a
   Support ID.
2. Turn the switch off: the Support ID disappears straight away. Turn it on again: nothing shows during its
   turn-off wait; it appears once the switch is on.
3. A Mac set up before 0.8.15 (switch off, never migrated): no Support ID anywhere in Settings.
4. iPhone/iPad with the switch on: its Home **Turn off** card shows the same row under *In an emergency*;
   *Device details* has the switch but no Support ID. With the switch off: no Support ID on the card.
5. Turn the phone off (trial day, finished wait, or a support code): after a refresh the card is **Turned
   off** and no Support ID shows. Same on this Mac once its wait is over.
6. A support code issued for the shown ID still works as before (PAX-ESCROW-014 for another device's ID).

### v0.8.27: support code paste

1. Copy a full support code from an email (grouped in fives, with line breaks; also try it in lower case).
   Paste it into *In an emergency › I have a support code* on this Mac and on an iPhone's card: it appears at
   once, with no beachball or typing lag. *Use support code* becomes available straight away.
2. Click elsewhere: the field shows the code tidied (upper case, no spaces). Return or *Use support code*
   sends it; a code for another device still gives PAX-ESCROW-014.

### v0.8.27: Blocked Sites / Apps lists only devices Pax is on

1. With a protected iPhone picked, Blocked Sites / Apps says "Blocking on <iPhone>" and lists its apps.
2. Turn Pax off on that iPhone and remove the profile. After a refresh (switch away and back, open the page
   or Home, or *Refresh status*), the page no longer names the iPhone or lists its apps: it shows this Mac (if
   protected) or the next phone still protected.
3. With no device left (the only phone turned off, or removed from the list, and this Mac not protected), the
   page shows "No devices are protected right now" and no sites, apps or pending changes.
4. On this Mac: after its turn-off wait ends, and again after *Remove Pax from this Mac*, the page no longer
   shows "Blocking on <this Mac>" or this Mac's apps.

