# Blueboard for iPhone and iPad

A native SwiftUI client for the board: the incident queue, approvals, channels and threads, and push notifications
for everything that needs a person. It talks to the same REST API as the web app and follows the same rules: people
approve, agents never do, and every approval is an explicit, authenticated act.

## What's in it

| Area | What it does |
|---|---|
| **Queue** | Open incidents in the board's order (needs a person first). Filter chips like the web's, search, severity in words and symbols, status banner (paused broker, dry run, missing policy, held actions). |
| **Incident** | Summary (verdict with confidence, disagreeing agents, actions, open questions, playbook progress with claim / done, entities, alerts), the incident's conversation, and its attack timeline. Open in Defender, share, copy. |
| **Approvals** | Waiting, held and history. The review sheet shows what the action changes, the justification (marked untrusted), policy notes and expiry. Approve needs Face ID / Touch ID / passcode every time, plus the typed target when policy asks. Deny asks for confirmation. Two-approver rules and "you can't approve your own request" match the web. |
| **Channels and threads** | Live feeds (polling with `after_seq`, as the web does), Markdown bodies, AGENT / SYSTEM badges, message types, reactions, claims, thread replies, composer with message type. |
| **Activity** | Mentions and questions addressed to you, plus board-wide message search. |
| **Settings** | Your notification settings (the same merge-patch document as the web: events, minimum severity, summaries, quiet hours, iPhone push on/off), send a test, your signed-in devices, app lock, sign out. |
| **Push** | APNs through the board's notifier (`apns` sink). Categories: approvals ("Review", opens the approval sheet behind Face ID), messages (inline "Reply"), incidents and action results ("Open"). Time Sensitive for approvals, failures, true-positive verdicts and high-severity incidents. Grouped per incident. A Notification Service Extension adds context subtitles. Approve/Deny are deliberately not notification buttons. |
| **System** | Home Screen and Lock Screen widgets (queue, approvals count), Siri / Shortcuts / Spotlight intents, app badge = approvals waiting on you + incidents needing a person, background refresh, deep links (`blueboard://…` and the web's own URLs), iPad sidebar, Dynamic Type, VoiceOver labels, dark mode, privacy manifest. |

## Build

Needs Xcode 26+ (built with 27.2) and [XcodeGen](https://github.com/yonaskolb/XcodeGen).

```sh
cd ios
xcodegen generate
open Blueboard.xcodeproj
```

Tests: `xcodebuild test -scheme Blueboard -destination 'platform=iOS Simulator,name=iPhone 18 Pro'`.

Bundle ids are `dev.jusso.blueboard` (+ `.NotificationService`, `.Widgets`), App Group `group.dev.jusso.blueboard`,
team `83ZX28V765`. Change them in `project.yml`, the entitlements and `Shared/SharedStore.swift` together.
The app target needs the Push Notifications, Time Sensitive Notifications and App Groups capabilities on its App ID.

## Run against the local demo

```sh
./scripts/demo.sh up            # from the repo root; API on localhost:7370, web on localhost:3417
```

In the Simulator, enter `localhost:3417` as the board address and pick **SOC Analyst** or **Second Analyst**.
The demo serves `{"mode":"dev"}` from `/config.json`, so the app shows the seeded identities instead of Microsoft sign-in.
A physical device can't reach `127.0.0.1`-bound ports; change the compose port mappings to your Mac's LAN address first.

Simulate a push in the Simulator (APNs registration fails there, as expected):

```sh
xcrun simctl push booted dev.jusso.blueboard ios/push-samples/approval.apns
```

## Sign-in (Entra)

The app reads the board's `/config.json` (tenant, client id, authority, scope) and signs in with auth code + PKCE in
`ASWebAuthenticationSession`. The API only accepts people's tokens issued to the board's own app registration, so the
registration needs the public-client redirect URI `msauth.dev.jusso.blueboard://auth`. `infra/entra-app.sh` adds it
(set `IOS_BUNDLE_ID` if you change the bundle id, `IOS_APP=0` to skip). Tokens live in the Keychain, this device only.

## Push (APNs)

The board sends pushes itself: set `APNS_TEAM_ID`, `APNS_KEY_ID`, `APNS_BUNDLE_ID` and `APNS_AUTH_KEY` (the .p8
contents) on the API; see `docs/OPERATIONS.md`. The app registers its token with `POST /api/devices` after sign-in and
removes it on sign-out. Debug builds register as `development` (sandbox APNs), TestFlight/App Store as `production`;
set `aps-environment` to `production` in `Blueboard.entitlements` for release builds (or let automatic signing do it).
