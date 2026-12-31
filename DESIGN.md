# Sigil DNS Design Direction

## Design Read

Reading this as: a native Windows 11 utility for privacy-conscious users, in a WinUI/Fluent native language, dial ENERGY 1 / RHYTHM 2 / MOTION 1.

## Identity

- Shield and status mark: the geometric shield with a state mark (check, exclamation, dash, or empty) is the product motif. It anchors the Status hero and repeats as a small state glyph beside the title in the header, so the shell belongs to this product.
- Protection is the focal point: Status leads with a state-tinted hero, one status pill, and the state's primary action. Other pages stay quieter work surfaces.
- Windows-native shell: left NavigationView rail, system Segoe UI, Fluent surfaces, and semantic status colors. The app should feel like part of Windows, not a branded website.

## Dials

- ENERGY 1: calm, task-first, no decorative noise.
- RHYTHM 2: each page has a composition built around its job instead of one repeated template: Status is a hero plus summary cards, Settings is a profile workspace list/editor beside general preferences, Rules is a compact list editor, and Logging is a config/view split.
- MOTION 1: hover, press, and focus feedback only; no looping or decorative animation.

## Page hierarchy

- Page titles: every page opens with a plain title (Status, Settings, Lists & rules, Logging, About), so the page names itself instead of relying on the rail.
- Status: the hero carries the state, the primary action, and the profile summary; connection, filtering, lists, and cache cards follow as supporting detail.
- Settings: Service comes first, then Profiles and the selected profile editor (Connection, Failover, Filtering, Cache with one Save), followed by Appearance and Window & tray. Profile configuration is the main job, so general preferences sit lower.
- Lists & rules: one compact row grammar for filter lists and per-domain rules; rule rows stay flat with a numbered header, domains, kind, target, and one control cluster instead of nested bordered panels.
- Logging: configuration (level, path, Apply) sits above the live viewer, which names its own state (watching, not found, error, refresh off, logging off) and pending restart.
- About: identity, version, update check, and real links only.

## Purpose notes

- Hero gradient: separates the protected or anomaly state from ordinary cards; the tint comes from the state color so the focal point changes with the state.
- Status dot glow: marks a running protection state only, on one element.
- Cards: one panel per data group; cards differ in weight according to their job rather than sharing one fixed template. Shadows are reserved for floating layers (toasts and dialogs), not cards.
- Semantic color: success, warning, error, and accent carry state; neutrals carry structure.
- Field labels and states: every form control carries a visible label or group heading as its label; errors appear inline next to the field; Save and Apply wait until there is an actual valid change; destructive list/rule controls carry row-specific accessible names.
- Copy uses one verb per action: Start protection, Stop protection, Restore DNS, Install service, Uninstall service, Save profile, Apply logging, Update filter lists.
- Existing em dashes in older copy are intentional owner copy and are retained.
