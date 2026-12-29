# Design system

Tokens live in `dashboard/src/app/globals.css`, components in `dashboard/src/components/`.

The first design followed section 13 of the master plan: dark blue, cyan, square panels and a rail of
icons. The owner turned it down on 2026-12-24, so its colours, fonts and frames no longer apply. The other
rules of that section do: real data only, every state of a screen, reduced motion, integrated graphics.

| Role | Token | Value |
|---|---|---|
| Page, panel, raised (the sea in three depths) | `base`, `panel`, `raised` | `#062f3c`, `#0b3d4a`, `#14525f` |
| Divider, control edge | `line`, `edge` | `#2b5c67`, `#83a9ad` |
| Text: main, secondary, quiet | `ink`, `soft`, `faint` | `#fff3e2`, `#e0d6c6`, `#a9bab7` |
| Action and selection (lamplight) | `accent` | `#ffc978` |
| Outside sources and AI | `intel` | `#cdb9ff` |
| Healthy, warning, problem | `ok`, `warn`, `bad` | `#7fe3c0`, `#ff9f55`, `#ff8a7a` |
| Fill behind white words on the picture | `alarm` | `#ff3d2e` |

The island adds terracotta, teal, sand and gold. They are in `src/lib/city.ts` and carry no meaning.
`text-base` is a trap: Tailwind reads it as the colour `base`, so write the size out.

- **Type:** Outfit for text, Unbounded (`font-display`) for headings and key figures, JetBrains Mono
  for codes, addresses and fingerprints. Bundled, never fetched.
- **Spacing:** steps of 4 px.
- **Status** always pairs an icon with words. Colour alone never carries meaning, and green appears
  only for something that was checked.
- **Charts:** one measure each, one axis, 2 px line, visible gaps, a tooltip and a table view.
- **Radar:** the inner ring is the local network, the outer one the internet, and a program keeps its
  place. A filled dot is connected, a hollow one closing. Yellow is observed. Only an open security event
  changes the colour, and it adds a ring. The list beside the map holds the same information as text.
- **Island:** the Command Center, drawn by `src/lib/world.ts`. The city stands for SENTINEL X. Its houses are
  scenery, its eight landmarks are places (`src/lib/places.ts`), and every page is in one of them. Its shield
  has the worst state of your devices. Each device is an island. A tower is a program, a boat an address it is
  connected to, a light on the line an open connection. A shield is a group of the device's own checks: whole
  when all are fine, with gaps for a warning, mostly holes when a protection is off, dots when not checked. A
  pillar of light stands where an open event needs you, and an open serious one turns the sky red. The panel
  has every fact and action of the picture as text and buttons, and the place is in the page address.
- **Speed:** 30 frames a second at rest, none in a hidden tab, shadows drawn once. Slow computers get fewer
  pixels, then a still picture. Without WebGL, `src/lib/scene.ts` draws the same facts flat.
- **Menu:** the line at the bottom has one stop for each landmark. "All rooms" has every page by name. Ctrl
  and K finds pages, devices and programs. There is no sidebar and no bar across the top.
- **Pages:** open sections on the sea, without boxes. The picture at the top is the page's landmark. The eight
  pictures in `public/island/` are taken from the same island.
- **Rewind:** the strip that the round button opens is the slider's track. Its height is the number of connected
  addresses, a gap means that nothing was reported, and a red or yellow line is an open event. In the
  past it is night, nothing moves, and shields are dotted, because their state is not kept.
- **Voyage:** the timeline of Digital Forensics, drawn by `src/lib/voyage.ts` from `src/lib/wake.ts`. The city is now, and the
  way out to sea leads back in time, where it gets darker. Each device has a lane. A red or amber pillar with ▲ is a finding, a
  blue buoy with ◆ a change, a cream flag a decision, a lantern an access. Blue `#6fc3ff` means "changed" only there. Gates are
  midnights, or full hours, or Mondays. Fog is a time without reports, dashes are a time of which that is not known. The strip
  and the list hold the same records, and stay without WebGL.
- **Report:** a page of cream paper (`packages/security-core/sentinel_core/report.css`), written by one renderer for the dashboard
  and the agent. Each day is an island: a floor for each change or decision, a light for each finding, fog for silence. It opens
  with what needs you, as a sentence and never as a score, and ends with what it cannot know.
- **Vault:** a round door in `vault-door.tsx`. Shut with its bolts out means locked. Open, the lit room behind it is the place to drop
  files. It moves only when the state changes, in about a second, and the words beside it say the same. The app draws the same door in `VaultScreen.kt`.
- **Replay:** one step per record, with its time. A change that only happened shortly before says that
  this proves no link.
- **Calm:** the island alone, with the time and how fresh the data is. Silence must not look like
  safety, so a lost connection ends it.
- **Sound:** two quiet notes, off by default, and never the only sign of anything.
- **Device:** a hexagon with one side per check, in the order of its list. Grey means not checked.
- **Shape:** round buttons and soft corners. Only what floats over the picture has a fill.
- **Posture:** a state in words, never a score, because nothing measures one.
- **Motion:** 160 ms for colour changes, 240 ms for a dialog. On the map, marks run along
  connections that are open, and a sweep turns once when a new snapshot arrives. A device that is not
  live shows neither. The camera of the Command Center needs about a second for a flight, so that you
  see where you are going. At rest it drifts a little. Nothing else moves, and reduced motion turns all of it off.
- **Layout:** on phones the picture is above the words, from 1024 px they lie over it. A second column from 1280 px.
- **Phone app:** the same colours, type and line at the bottom (`Look.kt`, `Screens.kt`). Its island is a turntable of
  48 pictures for the evening and 48 for the alarm, because a cheap phone is too slow for live 3D. To redo them,
  build the scene with `cd dashboard && node pictures/render.mjs OUT phone` and save the results as WebP in
  `agents/android/app/src/main/assets/island/`. The camera's numbers are in `pictures/scene.ts` and in
  `Island.kt`, and must stay the same in both. The shield has the state of the phone's last check, and there is none before it.
- **Around (phone app):** drawn live by `Sea.kt`, in the colours of the island. The lighthouse is the phone, and its light turns only
  while it searches. A nearer light has a stronger signal; the outer line is for devices without one. The direction means
  nothing, and the screen says so. Coral is a possible camera, gold a tag, teal your Wi-Fi, cream Bluetooth, lilac a
  network. The list below has everything in words.
- **Lookout (phone app):** three small drawings in `LookoutScreen.kt`: your router with a light for each device, new ones farther out in
  gold; a path through three places that fills up; a padlock, open or closed. The words beside them say the same.
- **Words:** say what happened and what to do next. "Not measured" and "Not checked" are answers.

Every control works. A module that is not built says so and shows no data.
