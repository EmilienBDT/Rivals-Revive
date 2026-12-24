# Rivals Revive — English base catalog (en)
# All UI strings, status labels, actionable diagnostics, tray actions, and settings.
# New locales should mirror these message IDs; missing keys automatically fall back to English.

## App shell & single instance
app-name = Rivals Revive
app-tagline = Community multiplayer launcher for Need for Speed Rivals
app-single-instance-title = Rivals Revive is already running
app-single-instance-body = Another instance is already open. Focus the existing window or reopen it from the system tray.

## Navigation tabs
tab-host = Host
tab-join = Join
tab-settings = Settings

## System tray
tray-open = Open Rivals Revive
tray-quit = Quit
tray-status-idle = Status: Idle
tray-status-hosting = Status: Hosting server
tray-status-connected = Status: Connected

## Common labels & actions
action-save = Save
action-cancel = Cancel
action-close = Close
action-copy = Copy
action-retry = Retry
action-refresh = Refresh
action-open-folder = Open folder
label-yes = Yes
label-no = No
label-none = None

## Host tab
host-visibility-label = Server visibility
host-visibility-public = Public
host-visibility-private = Private
host-server-name-label = Server name
host-server-name-placeholder = Enter a server name (3-48 ASCII characters)
host-max-players-label = Maximum players
host-max-players-hint = Set to 0 for unlimited players (each AllDrive session holds up to 6 players).
host-password-label = Server password
host-password-placeholder = Enter a password (4-128 characters)
host-start-button = Start server
host-stop-button = Stop server
host-stopping-button = Stopping...

host-step-checking-ports = Checking local ports and network readiness...
host-step-preparing-pki = Preparing local TLS certificates...
host-step-starting-iroh = Starting encrypted iroh tunnel...
host-step-binding-listeners = Binding Blaze and QoS listeners...
host-step-registering-worker = Registering public server in the online directory...
host-step-ready = Server is online and ready for players.

host-status-stopped = Stopped
host-status-starting = Starting
host-status-running = Running
host-status-degraded = Degraded
host-status-error = Error
host-uptime-label = Uptime: { $uptime }
host-ping-label = Ping: { $ms } ms
host-ping-refresh = Refresh ping
host-players-count = Players: { $current } / { $max }
host-players-count-unlimited = Players: { $current } (unlimited)

host-error-port-in-use = Local port { $port } is already in use by another application.
host-error-port-in-use-fix = Close any conflicting process (such as another launcher or server) and try starting again.
host-error-firewall-blocked = Network access appears to be blocked by a firewall or security policy.
host-error-firewall-blocked-fix = Allow Rivals Revive in Windows Defender Firewall for private and public networks, then retry.
host-error-worker-unreachable = Unable to reach the public server directory right now.
host-error-worker-unreachable-fix = Check your internet connection or switch to a Private server while the directory is unreachable.
host-error-invalid-config = Invalid server configuration: { $reason }
host-error-software = Unexpected internal error: { $details }. Please attach a redacted bug report when reporting this issue.

host-activity-title = Server activity
host-activity-empty = No activity recorded yet.
host-activity-player-joined = { $player } joined the server.
host-activity-player-left = { $player } left the server.
host-activity-session-created = Session { $session } was created.
host-activity-session-removed = Session { $session } was removed.
host-sessions-title = Active sessions
host-session-row = Session { $session } — { $count } players
host-action-kick = Kick
host-action-ban = Ban
host-action-unban = Unban
host-banlist-title = Banned players (EA Account ID)
host-banlist-empty = No banned players.
host-ban-confirm = Ban { $player } (EA ID: { $ea_id }) from this server?
host-ban-confirm-simple = Do you really want to ban { $player }?
host-stop-confirm = Do you really want to stop the server?
host-fix-firewall = Configure Firewall
host-switch-private = Switch to Private
host-open-logs = Open Logs Folder

host-console-title = Server console & history
host-console-clear = Clear view
host-console-copy = Copy logs
host-console-filter-level = Log level

## Join tab
join-public-title = Public servers
join-public-empty = No public servers are currently online.
join-public-refresh = Refresh list
join-public-last-updated = Updated { $seconds }s ago
join-col-server = Server
join-col-players = Players
join-col-ping = Ping
join-col-action = Action
join-action-join = Join
join-action-disconnect = Disconnect
join-action-full = Full
join-action-blocked = Blocked
join-ping-ms = { $ms } ms
join-ping-unknown = --
join-players-ratio = { $current } / { $max }
join-players-unlimited = { $current } (unlimited)
join-sessions-title = Active sessions
join-session-auto = Automatic (first available public session)
join-session-create-public = Create a new public session
join-session-create-private = Create a new private session
join-session-row = Session { $session } — { $current } / { $max } players

join-private-title = Join a private server
join-private-name-label = Server name
join-private-name-placeholder = Enter the exact server name
join-private-password-label = Password
join-private-password-placeholder = Enter the server password
join-private-submit = Join private server

join-status-disconnected = Disconnected
join-status-connecting = Connecting...
join-status-connected = Connected to { $server }
join-status-blocked = Blocked
join-status-error = Connection error

join-error-invalid-password = The password entered for this server is incorrect.
join-error-server-full = This server has reached its maximum player capacity.
join-error-banned = You have been banned from this server.
join-error-not-found = No active server matches the provided name.
join-error-hosts-permission = Permission denied while updating the Windows hosts file.
join-error-hosts-permission-fix = Approve the administrator prompt or run Rivals Revive with elevated privileges when switching servers.
join-error-cert-trust = The local TLS certificate could not be installed in the Windows trust store.
join-error-cert-trust-fix = Approve the certificate prompt so Need for Speed Rivals can connect securely over localhost.

join-ready-banner = You are connected to { $server }. You can now launch Need for Speed Rivals.
join-launch-game-button = Launch game
join-launch-ea-options-title = Advanced EA App launch options
join-launch-ea-args-label = Additional launch arguments
join-launch-ea-args-placeholder = Example: -GameTime.MaxSimFps 60
join-launch-game-not-found = Need for Speed Rivals (NFS14.exe) was not found automatically.
join-launch-game-not-found-fix = Verify your EA App or Steam installation and check the detected game directory.

## Settings tab
settings-profile-title = Profile
settings-profile-nickname-label = Display nickname
settings-profile-nickname-hint = Defaults to your EA name, independent from your EA account, and editable at any time.
settings-profile-avatar-label = Profile logo
settings-profile-avatar-add = Add logo
settings-profile-avatar-change = Change logo
settings-profile-avatar-remove = Remove logo

settings-updates-title = Updates
settings-updates-auto-check = Check for updates automatically
settings-updates-check-now = Check for updates
settings-updates-checking = Checking for updates...
settings-updates-up-to-date = You are running the latest version.
settings-updates-available = Version { $version } is available. This notification is shown only once per release.
settings-updates-admin-note = Update checks also work when Rivals Revive is running as administrator.
settings-updates-error = Failed to check for updates: { $reason }

settings-personalization-title = Personalization
settings-theme-label = Theme
settings-theme-system = System default
settings-theme-light = Light
settings-theme-dark = Dark
settings-close-behavior-label = Close button behavior
settings-close-minimize-tray = Minimize to system tray
settings-close-exit = Exit application
settings-language-label = Language
settings-language-auto = Automatic (system language)

settings-info-title = Information
settings-info-version = Version: { $version }
settings-info-author = Author: { $author }
settings-info-license = License: { $license }
settings-info-report-bug = Report an issue
settings-info-generate-report = Generate redacted bug report
settings-info-logs-location = Logs folder: { $path }
settings-info-open-logs = Open logs folder
settings-info-security-title = Data security
settings-info-security-body = Passwords are hashed with Argon2id, local secrets are encrypted with ChaCha20-Poly1305 and protected by Windows DPAPI, peer traffic uses iroh TLS 1.3 end-to-end encryption, directory calls use HTTPS, and logs automatically redact sensitive tokens.
