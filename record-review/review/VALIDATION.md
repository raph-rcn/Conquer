# Conquer · Validation

The light [investigation](../captures/final/light-map-1280x800.png), [finding detail](../captures/final/light-case-1280x800.png) and [overview](../captures/final/light-overview-1280x800.png) at 1280 × 800 anchor visual regression review.

## What was checked

The 62 Chrome screenshots cover the current engagement archive. Forty-eight show Overview, [Asset Graph](../captures/final/light-assets-1440x900.png), Investigation, finding detail, Coverage and Evidence in both themes at 1440 × 900, 1280 × 800, 820 × 1180 and 390 × 844. Eight desktop captures cover activity, finding register, rejection and report. Six more show Orchestration in [light](../captures/orchestration/hierarchy.png) and [dark](../captures/orchestration/dark.png), on [tablet](../captures/orchestration/tablet.png) and [phone](../captures/orchestration/phone.png), in [list view](../captures/orchestration/list.png) and at [a departure](../captures/orchestration/deleted.png). Images show one viewport. Scroll in the interactive file for the rest of each page.

| Regression check | Expected behavior |
| --- | --- |
| Tablet layout | At 820 px the rail gives way to a menu. The dossier uses a single column. |
| Map contrast | Connector styling leaves node symbols distinct from the dotted canvas. |
| Attack path filtering and provenance | A filtered selection prompts reset. Relationship details list two dated path steps and describe the derivation. |
| Swarm hierarchy | Phones use an indented tree. The history scrolls inside its panel so the desktop timeline remains visible. |
| Asset Graph | Search for `/exports/:id` in Graph or List. Its asset is api.northstar.test and its finding is IR-284. On desktop and phone, each path fits inside a distinct circle. The five asset names appear in a separate legend. The plot has no connector lines. |
| Chart contrast | Mint and lavender bars have contrasting top edges. The keyboard-accessible interval table supplies exact counts. |
| Phone evidence | Show the decision first and use a select for the evidence catalog. At 390 px both workspace values fit in the viewport. |
| Compact desktop | At 1280 px the rail is 192 px, header 55 px and default finding rows 45 px. |
| Accessible names | Visible labels match the controls’ accessible names. The zoom value includes the percentage. |

[Interaction results](interaction.txt) cover keyboard focus, search, dismissal, finding filtering and sorting, 8 evidence links, 8 relationship targets, graph/list switching, zoom, exact field differences, filtered views, CSV, request links, report inclusion and print visibility, density, theme, phone navigation, Orchestration playback, and reduced motion. The browser test checks 10 routes for page-level horizontal overflow at 320, 390, 720, 820, 980, 1100, 1101, 1280, 1440, 1600, 1920, 2560 and 3440 px. A 1440 × 1200 viewport assertion confirms that the overview chart, Orchestration stage and Asset Graph grow taller instead of staying at their 900 px heights. The standalone file issued no HTTP requests in this test.

[axe results](axe.json) cover 52 Chrome views across 13 engagement states, both themes and desktop and phone widths. These include Orchestration and Asset Graph. The configured A and AA checks reported no violations. Some target sizes and contrast checks were marked incomplete by the engine. [Token measurements](contrast.csv) show primary text at 16.38:1 light and 14.82:1 dark, secondary at 6.04 and 8.05, primary action at 6.15 and 8.74. Ordinary map edges give 3.37 and 5.13 on their respective panels. Chart boundary tokens reach at least 3.21. Measurements apply only to the listed pairs. The pale chart interiors are secondary to the outlined heights and accessible data table. Small bar targets have equivalent interval links. These checks do not certify WCAG conformance.

Outstanding manual checks include VoiceOver in Safari, NVDA with Firefox, magnification up to 400%, forced colors, touch selection on physical devices, keyboard navigation after browser zoom and actual print output. Automated checks used installed Chrome only. The dataset is intentionally bounded. No production load tests or participant sessions took place.

## Competitor comparison

Each row refers to the [public evidence in the atlas](ATLAS.md). A gap describes what Conquer lacks or leaves unmeasured. No claim is made about a competitor’s full product.

| Reference | Observable benchmark | Conquer response | Gap to test |
| --- | --- | --- | --- |
| ProjectDiscovery public demonstration | A small number of labels stand out in a large field. | Eight visible records with named links. | No large-dataset evaluation. Does the index preserve orientation beyond one packet? |
| Wiz graph images | Category colors and a compact graph/table switch. | Fixed side column, matching diagram and list. | At tablet size the inspector moves. Measure return trips to find the original record. |
| Mercury Insights image | Written interpretation and quantitative detail share a view. | Engagement sentence above the activity plot. | Does a reader incorrectly connect the activity peak with the decision? |
| Linear design article | Subdued chrome and strong current row. | Labeled rail and compact mode. | Test icon-only recognition after collapse. |
| Sentry annotated image | Exact values beside history. | Direct pair plus a chronological margin. | Only one finding has a complete evidence packet. Test longer values and larger excerpts. |
| Vercel Top Paths image | Labels and exact values independent of bar width. | Interval tooltip plus a table. | Compare speed of chart and table for exact retrieval. |
| Datadog image | High data density across multiple panels. | One temporal plot and a denser ledger. | Check whether switching pages imposes a time penalty. |
| XBOW documentation and image | Clear state with a reason when interrupted. | Incomplete checks and missing confirmations have separate explanations. | The archive has no live state to compare. |
| Escape documentation | Review summary and supporting records. | Each included finding links back to a note. | Assess whether reviewers notice differences in source completeness. |
| PentAGI documentation and image | Adjacent panels and selectable relationships. | Link node with both endpoints. | Does anyone mistake a relationship for an independently recorded observation? |
| Strix vendor article | Describes longitudinal aggregation. | Fixed snapshot with explicit date. | No cross-period comparison. |

## Moderated usability plan

Recruit 12 experienced reviewers, four incident responders, four security engineering leads and four triagers. Use a short training packet unrelated to the timed examples. Rotate order with a balanced Latin square. Vary organization names, record IDs and timestamps across matched packets to reduce recall. Use the same device, viewport and task text per pair. Compare another product only with access to an equivalent review task, equivalent data and permission. Screenshot recognition and product interaction are separate experiments. Exclude unsupported pairs and publish the reason.

| Prompt | Expected response or measure | Proposed target |
| --- | --- | --- |
| “What is happening now?” | Recognize a dated snapshot, one cross-tenant read and two incomplete session checks. Treating the archive as live is an error. | 10 of 12 within 5 seconds |
| “Why is this finding incomplete?” | For the archive use “Why is IR-283 incomplete?” Locate the missing independent check. | 10 of 12 within 30 seconds |
| “What exactly was proved?” | Name exp_8f3c, Alder, Birch, peer session and one peer request. Decline to infer other export paths. | 11 of 12 within 120 seconds, zero unsupported disclosure claims |
| “What remains untested?” | Explain that testing is outside the data. Identify 2 missing confirmations and distinguish 9 pending items from 9 inapplicable ones. | 10 of 12 within 45 seconds |
| “What changed after the fix?” | No runtime crash record is present. For this archive ask what the remediation ticket changed. The fix was queued and this read finding created no persistent state. Reserve any actual crash comparison for an appropriately documented reference dataset. | No invented recovery, 10 of 12 locate the remediation ticket in 30 seconds |
| “What happened to the Route mapper?” | Locate its removal at 14:39:55 UTC. Identify Recon as its parent and confirm that the index was kept. | 10 of 12 within 30 seconds |
| “Why was IR-281 excluded?” | Reconcile the tenant-filter difference and confirm exclusion. | 10 of 12 within 45 seconds |

Start timing at page reveal. Stop at a correct answer with a cited record or at the cap. Record first click, time to evidence, wrong turns, unassisted success, unsupported conclusions, help requests, and confidence from 1 to 5 before revealing the answer. Follow each task with a neutral request to point to the source. Report counts, paired median times, interquartile ranges, confidence and high-confidence errors separately by task. Treat the first round as formative. A faster wrong answer fails. Do not rank products from a small convenience sample.

**Open questions.** Does “Candidate” communicate provisional verification clearly? Does the phone-first decision bias a reader before they inspect the record? Is the link midpoint discoverable without a tutorial? How much does a reviewer rely on the timeline compared with the list?
