// Display fixtures only. No inputs from a service or from the surrounding project.
export const states = ['Verified', 'Candidate', 'Incomplete', 'Rejected'] as const
export type State = (typeof states)[number]
export type Case = {
  id: string
  title: string
  area: string
  owner: string
  state: State
  time: string
  summary: string
  record: string
  note: string
}
const fixture: [string, string, string, State, string, string, string, string][] = [
  [
    'Statement delivered to another workspace',
    'Statements',
    'Maya Chen',
    'Verified',
    '14:42',
    'A single Alder statement reached Birch’s inbox. The receipt confirms delivery. There is no record of anyone opening it.',
    'ST-2048',
    'Receipt D-882 records Birch as the destination. The statement register names Alder as owner.',
  ],
  [
    'Missing archive receipt',
    'Retention',
    'Eli Brooks',
    'Incomplete',
    '14:38',
    'The December retention batch has no closing receipt in this archive.',
    'AR-186',
    'Archive confirmation is missing. Completion remains unknown.',
  ],
  [
    'Duplicate refund notice',
    'Notifications',
    'Nora Singh',
    'Candidate',
    '14:35',
    'Two notices refer to one refund. A second payment has not been established.',
    'RF-308',
    'The ledger extract is awaiting review.',
  ],
  [
    'Invoice amounts differ in preview',
    'Billing',
    'Theo Park',
    'Rejected',
    '14:31',
    'The preview excluded tax. Both final amounts match when tax is included.',
    'IN-771',
    'Preview 120.00 plus tax 24.00 matches the posted 144.00 EUR.',
  ],
  [
    'Receipt arrived after the deadline',
    'Payments',
    'Eli Brooks',
    'Verified',
    '14:26',
    'One payment receipt arrived 18 minutes after the stated cutoff.',
    'RC-612',
    'Cutoff 13:30 UTC. Receipt 13:48 UTC.',
  ],
  [
    'Unconfirmed deletion of a draft',
    'Retention',
    'Maya Chen',
    'Incomplete',
    '14:21',
    'The deletion entry has no independent confirmation.',
    'DR-289',
    'Custodian sign-off is missing. No deletion claim can be made.',
  ],
  [
    'Unexpected statement language',
    'Statements',
    'Nora Singh',
    'Candidate',
    '14:18',
    'One statement is in English. The historical locale is still under review.',
    'ST-885',
    'The current preference is French. The original preference is unknown.',
  ],
  [
    'Second inbox delivery',
    'Notifications',
    'Theo Park',
    'Rejected',
    '14:12',
    'Two index entries reference the same receipt. Only one delivery is recorded.',
    'DL-418',
    'Both entries refer to receipt R-624.',
  ],
  [
    'Delayed balance adjustment',
    'Payments',
    'Maya Chen',
    'Candidate',
    '14:08',
    'One balance summary predates a scheduled adjustment. Its closing balance is under review.',
    'BL-743',
    'The summary is timestamped 13:08 UTC. The closing entry is unreviewed.',
  ],
  [
    'Duplicate monthly fee',
    'Billing',
    'Eli Brooks',
    'Rejected',
    '13:58',
    'One fee was reversed on the same ledger. A single fee remains.',
    'FE-069',
    'Entries of +4, +4 and −4 EUR yield a single 4 EUR fee.',
  ],
  [
    'Incorrect invoice date',
    'Billing',
    'Nora Singh',
    'Verified',
    '13:47',
    'The invoice date precedes the recorded service date by a day.',
    'IN-516',
    'Service date 18 Dec. Printed date 17 Dec. Both use UTC.',
  ],
  [
    'Unsigned dispatch record',
    'Statements',
    'Theo Park',
    'Candidate',
    '13:40',
    'A delivery note has no visible signature. The original register is pending review.',
    'DN-504',
    'The display copy masks the signature field.',
  ],
]
export const cases: Case[] = fixture.map(([title, area, owner, state, time, summary, record, note], i) => ({
  id: 'IR-' + (284 - i),
  title,
  area,
  owner,
  state,
  time,
  summary,
  record,
  note,
}))
export const counts = (state: State) => cases.filter((c) => c.state === state).length
export const day = '18 Dec 2026'
export const at = '15:00 UTC'
export const nodes = [
  {
    id: 'E-021',
    name: 'Owner register',
    kind: 'Source',
    time: '12:14:08',
    by: 'Records office',
    text: 'The statement register assigns ST-2048 to Alder at the time of dispatch.',
    fields: { statement: 'ST-2048', workspace: 'Alder', owner_id: 'ORG-17', recipient: '[redacted]' },
    x: 13,
    y: 16,
  },
  {
    id: 'E-022',
    name: 'Delivery receipt',
    kind: 'Source',
    time: '12:42:11',
    by: 'Mail archive',
    text: 'Birch’s inbox accepted one copy of ST-2048. A receipt establishes delivery only.',
    fields: {
      statement: 'ST-2048',
      workspace: 'Birch',
      receipt: 'D-882',
      delivered: '1 copy',
      recipient: '[redacted]',
    },
    x: 13,
    y: 50,
  },
  {
    id: 'E-023',
    name: 'Inbox journal',
    kind: 'Source',
    time: '12:46:05',
    by: 'Records office',
    text: 'Birch’s journal lists one arrival. The export contains no read history.',
    fields: { receipt: 'D-882', inbox: 'Birch', arrivals: '1', opened: 'unknown' },
    x: 13,
    y: 84,
  },
  {
    id: 'E-024',
    name: 'Owner mismatch',
    kind: 'Check',
    time: '13:10:17',
    by: 'Jon Bell',
    text: 'Both records identify ST-2048. The registered owner is Alder and the delivery destination is Birch.',
    fields: { object: 'ST-2048', register: 'Alder', receipt: 'Birch', match: 'false' },
    x: 38,
    y: 30,
  },
  {
    id: 'E-025',
    name: 'Receipt match',
    kind: 'Check',
    time: '13:23:44',
    by: 'Jon Bell',
    text: 'The mail archive and the receiving inbox both identify receipt D-882. There is a single arrival.',
    fields: { receipt: 'D-882', copies: '1', same_receipt: 'true' },
    x: 38,
    y: 70,
  },
  {
    id: 'E-026',
    name: 'Delivery verified',
    kind: 'Decision',
    time: '14:42:06',
    by: 'Maya Chen',
    text: cases[0].summary,
    fields: { case: 'IR-284', decision: 'Verified', confirmed: 'delivery', viewed: 'unknown' },
    x: 63,
    y: 50,
  },
  {
    id: 'E-027',
    name: 'Recall logged',
    kind: 'Follow-up',
    time: '14:46:01',
    by: 'Care team',
    text: 'The care team recorded a recall. There is no deletion receipt in the snapshot.',
    fields: { receipt: 'D-882', recall: 'recorded', deletion: 'unconfirmed' },
    x: 87,
    y: 30,
  },
  {
    id: 'E-028',
    name: 'Review note',
    kind: 'Follow-up',
    time: '14:51:23',
    by: 'Maya Chen',
    text: 'The review covers one statement and one receipt. No conclusion was reached about other statements.',
    fields: { scope: '1 statement', retention: 'pending', review: 'open' },
    x: 87,
    y: 70,
  },
]
export const links = [
  [0, 3, 'Names the owner', 'The register identifies the owning workspace.'],
  [1, 3, 'Names the destination', 'The receipt identifies the receiving workspace for the same statement.'],
  [1, 4, 'Provides the receipt', 'The dispatch copy contains D-882.'],
  [2, 4, 'Confirms the arrival', 'The inbox journal independently lists D-882.'],
  [3, 5, 'Establishes a difference', 'Alder and Birch are distinct workspace labels in the register.'],
  [4, 5, 'Confirms delivery', 'The inbox journal corroborates a single delivery.'],
  [5, 6, 'Records follow-up', 'The recall entry cites the recorded decision.'],
  [5, 7, 'Limits the conclusion', 'The note narrows the decision to one statement.'],
].map(([a, b, label, text], i) => ({
  id: 'L-0' + (i + 1),
  a: nodes[Number(a)],
  b: nodes[Number(b)],
  label: String(label),
  text: String(text),
}))
export const series = ['Register', 'Delivery', 'Review']
export const clock = (minute: number) =>
  String(12 + Math.floor(minute / 60)).padStart(2, '0') + ':' + String(minute % 60).padStart(2, '0')
const totals = [
  5, 7, 5, 8, 11, 8, 7, 12, 16, 12, 10, 7, 6, 9, 13, 16, 13, 19, 24, 17, 14, 12, 10, 7, 8, 11, 17, 16, 11,
  9, 6, 9, 8, 11, 7, 4,
]
export const bins = totals.map((n, i) => {
  const a = Math.round(n * (0.39 + Math.sin(i * 0.65) * 0.14)),
    b = Math.round(n * (0.37 + Math.cos(i * 0.39) * 0.085))
  return { start: clock(i * 5), end: clock(i * 5 + 5), values: [a, b, n - a - b], n }
})
export const sum = totals.reduce((a, b) => a + b, 0)
export const activity = bins
  .flatMap(({ start, values }, i) =>
    values.flatMap((v, k) =>
      Array.from({ length: v }, (_, j) => ({
        id: 'IX-' + (10000 + 100 * i + 30 * k + j),
        source: series[k],
        bucket: start,
        time: clock(i * 5 + (j % 5)) + ':' + String((j * 11 + k * 7 + i) % 60).padStart(2, '0'),
        title: [
          ['Owner entry indexed', 'Register copy archived', 'Workspace label recorded'],
          ['Dispatch receipt filed', 'Inbox entry indexed', 'Delivery note archived'],
          ['Record classified', 'Review note attached', 'Summary archived'],
        ][k][(j + i) % 3],
      })),
    ),
  )
  .sort((a, b) => b.time.localeCompare(a.time) || a.id.localeCompare(b.id))
