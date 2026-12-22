# Design system

Tokens live in `dashboard/src/app/globals.css`, components in `dashboard/src/components/`.

| Role | Token | Value |
|---|---|---|
| Page, panel, raised | `base`, `panel`, `raised` | `#0c0e11`, `#13161a`, `#1b1f25` |
| Divider, control edge | `line`, `edge` | `#272c34`, `#6b7683` |
| Text: main, secondary, quiet | `ink`, `soft`, `faint` | `#e7eaee`, `#a9b2bd`, `#87919d` |
| Action, selection, chart line | `accent` | `#58b7e6` |
| Healthy, warning, problem | `ok`, `warn`, `bad` | `#4bbd8a`, `#e3a83f`, `#ee6f68` |

- **Type:** IBM Plex Sans, with Plex Mono for codes and fingerprints. Bundled, never fetched.
- **Status** always pairs an icon with words. Colour alone never carries meaning, and green appears
  only for something that was checked.
- **Charts:** one measure each, one axis, 2 px line, visible gaps, a tooltip and a table view.
- **Motion:** colour transitions only. Reduced motion is respected.
- **Layout:** one column on phones, the sidebar from 1024 px, a second column from 1280 px.
- **Words:** say what happened and what to do next. "Not measured" and "Not checked" are answers.

Every control works. A module that is not built says so and shows no data.
