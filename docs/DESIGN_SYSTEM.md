# Design system

Tokens live in `dashboard/src/app/globals.css`, components in `dashboard/src/components/`.

The colours and fonts are the ones in section 13 of the master plan.

| Role | Token | Value |
|---|---|---|
| Page, panel, raised (Void, Graphite, Elevated) | `base`, `panel`, `raised` | `#090d14`, `#151e2b`, `#1c2938` |
| Divider, control edge | `line`, `edge` | `#283749`, `#6b7d92` |
| Text: main, secondary, quiet (Frost, between, Muted) | `ink`, `soft`, `faint` | `#e4edf5`, `#b4c1cf`, `#8292a5` |
| Action, selection, observed data (Signal Cyan) | `accent` | `#18b8d5` |
| Outside sources and AI (Intelligence Violet) | `intel` | `#8b72ff` |
| Healthy, warning, problem | `ok`, `warn`, `bad` | `#37c98a`, `#e7ad52`, `#f06470` |

The plan does not give `line`, `edge` and `soft`. They sit between its own values. Every text colour
has a contrast of at least 4.5 to 1 on all three surfaces. `intel` reaches 4.2 on `raised`, so there
it is for icons and marks, not for text.

- **Type:** Inter for text, Space Grotesk (`font-display`) for headings and key figures, JetBrains Mono
  for codes, addresses and fingerprints. Bundled, never fetched.
- **Spacing:** steps of 4 px.
- **Status** always pairs an icon with words. Colour alone never carries meaning, and green appears
  only for something that was checked.
- **Charts:** one measure each, one axis, 2 px line, visible gaps, a tooltip and a table view.
- **Radar:** the inner ring is the local network, the outer one the internet, and a program keeps its
  place. A filled dot is connected, a hollow one closing. Cyan is observed. Only an open security event
  changes the colour, and it adds a ring. The list beside the map holds the same information as text.
- **Space:** the Command Center. A wall is a group of a device's own checks: whole when all are fine,
  cracked for a warning, mostly holes when a protection is off, dotted when not checked. A hexagon is a
  program, a diamond an open event that no connected program explains, a line a connection. Shorter
  lines end on the local network. The hub is this backend, because that is where devices report. Canvas
  only, so it runs on integrated graphics: 30 frames a second at rest, none in a hidden tab. The panel
  has every fact and action of the picture as text and buttons, and the place is in the page address.
- **Rewind:** the strip under the space is the slider's track. Its height is the number of connected
  addresses, a gap means that nothing was reported, and a red or yellow line is an open event. In the
  past nothing moves, and walls are dotted, because their state is not kept.
- **Replay:** one step per record, with its time. A change that only happened shortly before says that
  this proves no link.
- **Calm:** the space alone, dimmed, with the time and how fresh the data is. Silence must not look like
  safety, so a lost connection ends it.
- **Sound:** two quiet notes, off by default, and never the only sign of anything.
- **Device:** a hexagon with one side per check, in the order of its list. Grey means not checked.
- **Frame:** square panels with two cyan corner marks. No glow and no drop shadow.
- **Posture:** a state in words, never a score, because nothing measures one.
- **Motion:** 160 ms for colour changes, 200 ms for a dialog and the rail. On the map, marks run along
  connections that are open, and a sweep turns once when a new snapshot arrives. A device that is not
  live shows neither. The camera of the Command Center needs about a second for a flight, so that you
  see where you are going. Nothing else moves, and reduced motion turns all of it off.
- **Layout:** one column on phones, the icon rail from 1024 px, a second column from 1280 px.
- **Words:** say what happened and what to do next. "Not measured" and "Not checked" are answers.

Every control works. A module that is not built says so and shows no data.
