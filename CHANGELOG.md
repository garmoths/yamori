# Changes

## 0.13.0 (2026-12-25)

The program is now called Yamori, and it has a logo. A yamori (家守) is the small gecko that lives on Japanese houses; its name means "protector of the house". Up to 0.12.0 it was called Nazar.

- The command is `yamori`. The services, the folders in `/etc` and `/var/lib`, the `YAMORI_` settings, the `yamori_` metrics and the headers follow
- New tokens start with `ymr_`, new keys with `ymk_`
- The gecko stands in the header, the footer, the browser tab and the embedded panel. On the sign-in page it climbs up from behind the name
- **An installation of 0.12.0 or older does not become a Yamori by updating.** Nothing was published under the old name, so there is no migration: install again

## 0.12.0 (2026-12-25)

Rule packs, and an installation that looks at the machine first.

- Three packs on the Rules page: Basic has the 267 bundled rules, Balanced adds 1,716 tested SigmaHQ rules of high severity, Wide adds all 3,302
- Only rules for logs that arrive are loaded. When a new kind of log appears, its rules follow within seconds
- A trial replays the stored events of the last seven days and shows how many more alerts a pack would raise. If one rule causes most of them, it starts switched off
- The SigmaHQ rules are downloaded only when a pack needs them. The program knows their checksum and refuses any other file
- `nazar install` shows the system, the logs and what is missing, then asks for a password and two things it cannot find out. `nazar install -check` only looks
- Web server logs in unusual places are found through the configuration of nginx and Apache

## 0.11.0 (2026-12-25)

Easier to read, colours with a meaning, and a key for everything that is done often.

- Text is larger and stronger: 15 px instead of 14, nothing to read below 13, and a contrast of at least 4.5 on every page in both themes
- Colours have one job each. Red, orange and yellow mean danger, blue means "you can act here" or "this is chosen", green means fine. The warm colours were spaced so that colour-blind readers tell them apart
- Severity is shown by rising bars, and by a coloured label at the top of an alert or incident. Charts have solid columns with a legend
- Keyboard shortcuts, shown on the buttons they press: `g` and a letter opens a page, `j` and `k` move through every list, `1` to `5` choose a period, `n` adds something new. `?` lists all of them and can switch them off
- The status of an alert is one click or one key, and `z` takes the last change back
- Fixed: in the rule editor the cursor could stand beside the letter it belonged to, and there was a scroll bar without need
- Fixed: on phones the bar for selected alerts was wider than the screen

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
