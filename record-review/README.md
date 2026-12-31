# Conquer · Read-only incident archive

Open [conquer.html](conquer.html) directly in a modern browser. The file includes the fonts, interface and synthetic data. Open **Appearance** to choose a light or dark theme and set table density.

[Review the design, research and checks](Review.html) · [Screenshots](review/DESIGN.md#archive-views) · [File inventory](FILES.txt)

## Try the archive

1. On Overview select **Investigate delivery**. Follow the arrow between Owner mismatch and Delivery verified. Inspect either endpoint, or select List for the same relationship.
2. Open **Cases** and select **Statement delivered to another workspace**. Compare records, then open the inbox journal. The case confirms delivery but cannot establish viewing or deletion.
3. Filter Coverage to **Missing**. Open an independent check, read the reason, then export the filtered subset.
4. Open **Invoice amounts differ in preview**. The tax adjustment explains rejection. The incident report contains only three verified decisions.
5. On Overview select the **13:30** bar or **5 min intervals**. Open an entry to review its timestamp and fields. Use Cmd/Ctrl K to jump to a page, case or evidence ID.
6. Open **Orchestration** to replay the archive team’s changes. Select a role to pause, follow its parent, or step through the creation and removal of sub-agents.
7. In [Asset Graph](conquer.html#/asset-graph), search for `/statements/monthly`. Select its bubble and open case IR-284 from the details panel. The legend names the five collections and opens their summaries.

## Boundary

Conquer is a read-only document archive. The records are fictional and the Orchestration timeline replays a scripted sequence offline. See [the scope and design](review/DESIGN.md), [reference URLs](review/ATLAS.md), [review results and open questions](review/VALIDATION.md) and [visual brief](review/DIRECTION.md).

## Repository inspection

Project notes read in full were `note0.txt`, `note1.txt`, `note2.txt`, `note3.txt`, `note4.txt`, `note5.txt`, `note6.txt`, `note7.txt` and `note8.txt`. The brief in `note0.txt` takes precedence. The three supplied screenshots guided the design. All archive files live under `record-review/`.

## Reproduce

Node 22 and locally installed Chrome were used. From this folder, run `npm ci` and `npm run build` to compile the offline file. Run `npm run dev` for the local Vite version. Run `npm run check` for interactions, `npm run a11y` for the page scans and token samples, `npm run capture` for the PNG sets, and `npm run guide` for Review.html. Playwright Core uses the local Chrome channel. Third-party notices are under [review/licenses](review/licenses/). Keep the captures folder with the review guide.
