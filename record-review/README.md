# Conquer · Read-only engagement archive

Open [conquer.html](conquer.html) directly in a modern browser. The file includes the fonts, interface and synthetic engagement data. Open **Appearance** to choose a light or dark theme and set table density.

[Review the design, research and checks](Review.html) · [Screenshots](review/DESIGN.md#engagement-views) · [File inventory](FILES.txt)

## Try the archive

1. On Overview select **Trace the proof**. The Investigation tab opens the attack path from the owner baseline to the verified effect. Follow the arrow between Ownership mismatch and Protected effect verified, or select List for the same path.
2. Open **Cases** and select **Cross-tenant export exposes owner canary**. Compare exchanges, then open the access log. The finding confirms a cross-tenant read but cannot establish that other export paths are affected.
3. Filter Coverage to **Missing**. Open an independent check, read the reason, then export the filtered subset.
4. Open **Search predicate looks injectable**. The tenant filter explains rejection. The engagement report contains only three verified findings.
5. On Overview select the **13:30** bar or **5 min intervals**. Open a request in the Activity tab to review its method, path, payload and response. Use Cmd/Ctrl K to jump to a page, finding or evidence ID.
6. Open **Orchestration** to replay the swarm’s changes. Select a role to pause, follow its parent, or step through the creation and removal of workers.
7. In [Asset Graph](conquer.html#/asset-graph), search for `/exports/:id`. Select its bubble and open finding IR-284 from the details panel. The legend names the five discovered assets and opens their summaries.

## Boundary

Conquer is a read-only engagement archive. The records are fictional and the Orchestration timeline replays a scripted sequence offline. See [the scope and design](review/DESIGN.md), [reference URLs](review/ATLAS.md), [review results and open questions](review/VALIDATION.md) and [visual brief](review/DIRECTION.md).

## Repository inspection

Project notes read in full were `note0.txt`, `note1.txt`, `note2.txt`, `note3.txt`, `note4.txt`, `note5.txt`, `note6.txt`, `note7.txt` and `note8.txt`. The brief in `note0.txt` takes precedence. The three supplied screenshots guided the design. All archive files live under `record-review/`.

## Reproduce

Node 22 and locally installed Chrome were used. From this folder, run `npm ci` and `npm run build` to compile the offline file. Run `npm run dev` for the local Vite version. Run `npm run check` for interactions, `npm run a11y` for the page scans and token samples, `npm run capture` for the PNG sets, and `npm run guide` for Review.html. Playwright Core uses the local Chrome channel. Third-party notices are under [review/licenses](review/licenses/). Keep the captures folder with the review guide.
