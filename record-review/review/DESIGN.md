# Conquer · Engagement archive

[Open Conquer](../conquer.html) · [Visual brief](DIRECTION.md) · [Research](ATLAS.md) · [Checks and usability plan](VALIDATION.md)

Wiz’s published graph gives its most saturated action to a selected record, while its public site reserves visual space for a statement of purpose. Linear shows how a quiet shell can keep a long list understandable. The annotated Sentry example makes the relevant detail easy to locate. [Source-by-source observations and limitations](ATLAS.md) separate public pages, screenshot evidence and vendor documentation.

**Design decision.** Use a strong name and short account of the finding at entry. Then give the evidence the most space. Conquer combines labeled navigation, a white or charcoal workspace, and a bounded evidence diagram. The folded mark is original. Nothing moves to imply a live connection.

**Boundary.** Conquer is a read-only engagement archive. All people, organizations, decisions and swarm changes are fictional. Coverage measures verification evidence. The interface works offline and has no event subscriptions.

## Engagement views

| Screen | Light | Dark | Tablet |
| --- | --- | --- | --- |
| Overview | [Summary](../captures/final/light-overview-1440x900.png) | [Summary](../captures/final/dark-overview-1440x900.png) | [Summary](../captures/final/light-overview-820x1180.png) |
| Orchestration | [Hierarchy](../captures/orchestration/hierarchy.png) | [New helper](../captures/orchestration/dark.png) | [Hierarchy](../captures/orchestration/tablet.png) |
| Asset Graph | [Assets](../captures/final/light-assets-1440x900.png) | [Assets](../captures/final/dark-assets-1440x900.png) | [Assets](../captures/final/light-assets-820x1180.png) |
| Investigation | [Attack path](../captures/final/light-map-1440x900.png) | [Attack path](../captures/final/dark-map-1440x900.png) | [Attack path](../captures/final/light-map-820x1180.png) |
| Case detail | [Decision](../captures/final/light-case-1440x900.png) | [Decision](../captures/final/dark-case-1440x900.png) | [Decision](../captures/final/light-case-820x1180.png) |

## Reading order and navigation

At five seconds the headline and summary should convey the cross-tenant read and the two incomplete session checks. At thirty seconds the reader should be able to name the verifier and distinguish a pending decision from a missing confirmation. Within two minutes they should be able to reconcile the two workspace labels, the peer response and the absence of evidence for other routes.

| Page | Primary question | Main interaction | Source or return |
| --- | --- | --- | --- |
| [Overview](../conquer.html#/overview) | What merits attention in this engagement? | Trace the proof | Opens the decision in the diagram. Status rows open a filtered finding register. |
| [Orchestration](../conquer.html#/orchestration) | Which agents are actively working the engagement? | Select a role to pause the demo | Follow its parent link or select a timestamped entry in Swarm activity to revisit that moment. |
| [Asset Graph](../conquer.html#/asset-graph) | Which asset and finding contain this endpoint? | Search by path, ID, verifier or title | Select [api.northstar.test](../conquer.html#/asset-graph/api.northstar.test), choose [`/exports/:id`](../conquer.html#/asset-graph/AC-284) and open its finding from the panel. |
| [Investigation](../conquer.html#/investigation/E-026) | Which attack path leads to this verified effect? | Select a step or link | The inspector links to the redacted extract. A [relationship](../conquer.html#/investigation/L-05) identifies both steps. List preserves the same selection. |
| [Activity](../conquer.html#/activity?from=13:30) | Which raw requests and payloads were tried? | Choose a five-minute interval and request | Inspect the method, path, payload and response under its UTC time. Phase is separate from finding history. |
| [Coverage](../conquer.html#/coverage) | Which required checks are absent? | Filter to Missing and open a cell | The dialog explains the state and links to the evidence or finding note. CSV contains filtered rows. |
| [Evidence](../conquer.html#/evidence/E-022) | Where do the source fields agree and differ? | Compare two extracts, then read the access log | An evidence ID returns to its path position. |
| [Cases](../conquer.html#/cases) | Which findings have a verification decision? | Sort, search or filter, then open a title | [IR-284](../conquer.html#/cases/IR-284) opens the verified cross-tenant read. [IR-281](../conquer.html#/cases/IR-281) explains rejection. The other findings are abbreviated verification notes. |
| [Report](../conquer.html#/report) | Which effects have support? | Read finding or print | Three verified findings. Coverage link and limitations remain separate from conclusions. |

Asset Graph indexes the five discovered assets in this offline archive. The finding register lists all decisions. Investigation traces the attack path behind one verified effect. Orchestration illustrates the swarm actively working that finding. Its scripted events never change the archive.

## Screen layout

At 1440 × 900 the left rail takes 216 px and the top bar takes 62 px. Main padding is 32 px above and 3vw on each side. The overview headline has one 40 px primary action, then a 26 px gap before a 2.1 to 1 chart/summary row and 22 px before the case register. The status ribbon shows proportion. Labels below it give exact counts and filter links. The upper summary and the first case remain visible together.

Orchestration arranges the coordinator, three agents and up to six sub-agents in three columns. The selected branch leads to a description, parent link and time in the side panel. A scrollable change history keeps the playback controls in reach. A newly created helper gets a New label. A [removed helper](../captures/orchestration/deleted.png) leaves a dashed outline for one step. The [list](../captures/orchestration/list.png) keeps role names, descriptions and state words together. On [phones](../captures/orchestration/phone.png), the timeline sits above an indented tree. Back to team restores focus to the selected role.

Asset Graph puts each fictional endpoint path inside an equal-sized bubble. Paths with a common prefix form a cluster. The canvas has no group headings or connector lines. A separate legend names the five assets. Hover over a legend entry or focus it to highlight its bubbles. Select it to see the asset in the panel. Selecting a bubble shows its local record without making a network request. Graph and List preserve the same selection. On [phones](../captures/final/light-assets-390x844.png), the legend appears above the plot and clusters use a taller arrangement.

Investigation starts its diagram around y=184. The 16 px gap separates a roughly 764 px canvas and a 358 px inspector. The inspector width is clamped between 294 and 358 px at 25vw. Four columns sit at 13%, 38%, 63% and 87%. Centers use the same normalized positions as the cubic curves. The map uses a 17 px dot pitch, 1.55 px ordinary links, 2 px selected links, 26 px focusable midpoint targets, 50 px symbols and a 58 px decision. The main panel has a 600 px diagram floor and local scroll. Zoom changes spacing, keeping text readable. At 1600 and above the main column fills the window, and the Asset Graph canvas takes the extra width. Vertical sizing is fluid as well: the overview chart, Asset Graph canvas, Orchestration stage and desktop Investigation map grow with viewport height. The report keeps a 900 px reading measure. At 1280 px the approved compact desktop layout has a 192 px rail, 55 px header, 38.4 px side gutters, 14 px gap, 320 px inspector and about 677 px for the diagram. The overview title is 34 px, other titles are 28 px, section headings are 16 px and default rows are 45 px.

From 1200 through 1359 the compact desktop rules apply. From 1101 through 1199 the fallback rail is 194 px. At 1100 and below a menu replaces it. At 980 and below the inspector moves underneath, and case metadata follows the article. At 820 the canvas and inspector fit with the evidence action visible. At 720 and below the inspector precedes the list, label/value pairs replace wide ledger rows and extracts stack. Below 650 initial investigation is List unless Map is explicit. At 600 the evidence index becomes a native select. No diagram is required to reach a record. The desktop rail can also collapse on demand.

## Type, space and color

Geist Variable has a tall lowercase, compact widths, tabular figures and a useful middle weight for small table text. The same names can move between map, paragraph and table without changing family. IBM Plex Mono separates IDs, precise times and preserved fields, keeping the register easy to scan. The photographs of other interfaces were never used to assign their fonts. Compared with the public Wiz heading/body pairing, this approach spends the second font on exact values, keeping small labels visually continuous.

| Role | Size and line height in px | Weight |
| --- | --- | --- |
| Entry title, page title | 38/46, 32/39, phone 29/35 | 630, 625 |
| Inspector, section, small heading | 22/27, 18/22, 14/17 | 625 |
| Dossier summary and reading text | 16/26 and 14/22 | 400 |
| Table title, body, labels | 13.5/20, 13/20, 12/18 | 550, 400, 540 |
| Chart and map captions | 11–12/17 | 400–600 |
| Technical values | 12/18.6 Plex, 11/17 for secondary IDs | 400 |

Start spacing at four pixels. Use 8–12 for controls, 16–24 for groups and 32 for main separation. Desktop table rows are 51 px or 41 px compact. A 37 px header distinguishes column labels from values. White space groups sections inside the dossier. One-pixel rules separate adjacent records. Panels have 12 px corners, controls 7 px. Small shadows indicate selection or elevation. Icons are simple 15–18 px outlines with 1.75 px strokes. The illustration budget is zero inside the archive.

| CSS token | Light | Dark | Meaning |
| --- | --- | --- | --- |
| base / panel / well | #F8F9FC / #FFFFFF / #F3F5F9 | #111420 / #1A1F2E / #22283A | Shell, reading surface, grouped fields |
| ink / sub | #191F31 / #596377 | #F1F3FC / #ABB6CC | Headings and supporting text |
| stroke / quiet / edge | #DDE2EB / #E9ECF2 / #838CA1 | #333C52 / #2B3347 / #8490AC | Separators, row rules, meaningful connectors |
| rail / railText | #171B2E / #C1C6D9 | #0D101C / #C1C6D9 | Persistent context |
| brand / tint / focus | #5145CE / #EEEDFF / #6955EA | #B4AAFF / #332E58 / #C8BCFF | Links, selection and keyboard focus |
| action / on / hover | #5849DD / #FFFFFF / #4234B8 | #B6ABFF / #18132F / #C8BFFF | Primary control |
| green / purple | #087455 / #6642BF | #63DBBA / #C3A3FF | Verified with check or candidate with dotted circle |
| amber / sub / red | #99530A / #596377 / #B63449 | #FFBD75 / #ABB6CC / #FF909C | Incomplete with slash, rejected with cross, reserved error |
| blue | #245FB8 | #8EBEFF | Source document |
| c1 / c2 / c3 | #5851D7 / #8584EF / #31988D | #8B82F4 / #B5BBFF / #54BBAE | Recon, hunt and verify boundaries. Light chart fills use #8B8CF7 and #79CEC3 for hunt and verify. |

Asset Graph uses violet for api.northstar.test, blue for app.northstar.test, ochre for auth.northstar.test, green for partner.northstar.test and berry (#AA3875 light, #F795CA dark) for widgets.northstar.test. The legend repeats each asset’s icon and color alongside its name. A solid fill and double ring identify the selected bubble. Filtering to one class centers its bubbles. [Cluster styles](../src/asset-graph.css) define the colors and phone layout.

In Investigation the keys denote record kind. Blue document, purple layers, green stamp and ochre clipboard distinguish source, check, decision and follow-up. The named status badge carries the decision. A patterned dot or a green node alone cannot assert a conclusion. [Actual CSS](../src/style.css) and [measured contrast](contrast.csv) accompany the table.

## Interaction and accessibility contract

Hover adds a subtle surface or underline. Selection changes the fill and ring, current attribute, object label and inspector. Keyboard focus uses a two-pixel outline and three-pixel gap. The skip link goes to main. Tab reaches navigation, controls, diagram targets and links. Enter activates links, Space toggles buttons. Cmd/Ctrl K searches page names, findings, asset IDs and evidence. Escape closes native dialogs. The histogram uses left/right keys over one tab stop. A table control supplies all 36 intervals with counted links when direct bars are too small. The graph’s list names both ends of each relationship. No task requires dragging or reacting within a time limit. Orchestration opens at change 7 of 15 and advances every 4.8 seconds until the final change. Selecting a role or leaving the tab pauses playback. The range control supports arrow keys, Home and End. With reduced motion enabled, playback starts paused.

Controls have accessible names, table headers expose sort state and the inspector uses a polite live region. A no-match view offers reset and hides the previous selection. Bad record IDs lead back to a safe index. This offline file has no streaming, loading or reconnect cycle. A read-only archive browser should retain the last dated snapshot if a replacement fails, explicitly name the failure and never silently update a historical view. This is a design constraint for readers, not a feature claim. Target WCAG 2.2 AA. Manual assistive-technology work remains in [validation](VALIDATION.md).

## Evidence contract and visual provenance

The archive uses [fixed evidence records](../src/records.ts). [Orchestration](../src/Orchestration.tsx) holds a separate sequence of 15 illustrated changes. All values are synthetic. Snapshot time is 18 December 2026 at 15:00 UTC. Selection, playback, display preferences and filters leave the source records unchanged. CSV files are prefixed DEMO and print retains the data label.

| Visual question | Required data and calculation | Open the source |
| --- | --- | --- |
| When were most requests sent? | 36 five-minute bins over [12:00,15:00). Each holds three counts. The fixture expands to 385 requests with ID, UTC time, bucket, phase, method, path, payload and status. The peak is 24 requests in [13:30,13:35). | Select a bin, then a request. Activity sorts by descending time, breaking ties on ID. A timestamp denotes when the request was sent. |
| How many findings meet each status? | Count finding IDs grouped by the single state. 3 verified, 4 candidate, 2 incomplete, 3 rejected. The stripe denominator is 12. Recent findings shows at most six. | Select the status then a finding title. Each finding stores its class, verifier, time, evidence ID, summary and note. |
| Who was in the swarm at a given moment? | Count the coordinator, three lanes and each worker present at the selected step. Working, Waiting and Done total the swarm size. A deleted role leaves the count immediately. The timeline shows sequence, with equal space per change. | Select a change for its UTC time, role, parent and state. Step forward to see the next change. |
| Which endpoints belong together? | Take one observed endpoint per finding and group the 12 labels by asset. Each bubble counts once. The legend and summary are outside the plot. | Select an endpoint and follow the panel link to its finding. |
| What supports the verification? | Eight named evidence nodes with kind, author, time, fields, explanation and coordinates. Eight directed references store two node IDs through references, label and explanation. The relation has no independent timestamp or verifier. | A midpoint opens both endpoints. Focus keeps direct neighbors. Search matches name, identifier, kind and recorder. Counts reflect the displayed subset. |
| What distinguishes owner from requester? | E-021 and E-022 share exp_8f3c but differ on workspace. E-023 independently lists a peer session. E-024 and E-025 are verification checks. E-026 is the recorded decision. E-027 and E-028 limit follow-up. | Compare the two workspaces and open the access log. Evidence history links each timestamp to its own extract. No inference about other routes. |
| What is missing? | Twelve findings × four check types. Nine cleanup cells are inapplicable. 28 present, 9 pending and 2 missing give 39 required entries. In this fixture, the coverage matrix is derived from finding state and one exception for pending remediation. The denominator remains global when filtered. | Open a cell for its reason and evidence or finding note. A missing item has no fabricated extract. |
| What belongs in the report? | Filter the finding list to Verified. Two abbreviated findings have verification notes only. A finding decision is supplied data, never inferred from color or a count. | Read finding opens the linked finding. |

Investigation covers one attack path. Asset Graph covers the 12 observed endpoints in the archive. For a larger archive use an index before a diagram, expand one group at a time, show displayed versus available counts and preserve the reader’s list cursor. This larger-data behavior has not been built or benchmarked.

## Implementation rationale

React renders the archive from typed records and the current selection. Vite bundles the offline viewer. Lucide supplies compact outline icons. TanStack Table owns finding sorting and column state. Native select, dialog, links and buttons support desktop and phone interaction. The eight-record diagram uses HTML targets above SVG paths sharing percentage coordinates. A full graph engine would add little to this fixed layout. CSS bars retain a real anchor for every interval. A small packaging script inlines the compiled JS, CSS and Latin font files into a single HTML file. There is no remote server state to synchronize. Theme and row density are stored locally. Browser history and hash links identify records and activity intervals. A browser reload resets transient search, sort and zoom.
