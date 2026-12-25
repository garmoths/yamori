# Changes

## 0.10.0 (2026-12-25)

A new interface, and a name that can be changed in one place.

- New header with a menu per section, new footer with the last hour, new sign-in page, and a bar at the bottom on phones
- Colour now only means danger or state. Everything else is black, white and grey
- Charts, large numbers and the logo are drawn as a board of lights. The overview shows events and alerts on one time axis
- Movement shows what changed: pages slide in the direction of the menu, rows move to their new place, numbers roll. People who ask their system for less motion see none of it
- The name comes from `build.Name`: pages, logo, icon, messages, reports, the terminal and authenticator apps follow it
- When the server cannot be reached, pages say so and load again by themselves once it is back
- Fixed: a dialog stayed open when the page behind it changed
- Fixed: selecting an alert with the keyboard lost the place in the list

## 0.9.0 (2026-12-25)

The first numbered version. It is complete enough to use, but has not yet run on a real production server.

- Look for attacks on one machine without a server: `check`, `watch`, `top`, `scan`
- Use a server from the terminal: `connect`, `status`, `alerts`, `show`, `close`, `search`
- Set up with one command each: `install`, `invite`, `join`, and `update` for agents, which goes back to the old version if the new one does not start
- `doctor` finds common faults and says how to fix them
- Connections page: a window for other admin panels, API keys, and reports about their logins
- The database has a size limit (`-max-size`, 10 GB), and an alert is raised before the disk is full
- Settings show the state of the server: version, storage, disk, last backup
- The interface is sent compressed and kept by the browser
- Lists show the most urgent first, and many alerts of one rule share a row
- 267 rules, now also for logins of websites and your own applications
- Fixed: in Apache logs shared by several sites, the site was taken for the visitor's address
