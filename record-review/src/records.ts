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
    'Cross-tenant export exposes owner canary',
    'Access Control',
    'Maya Chen',
    'Verified',
    '14:42',
    'Bob’s session read Alice’s private export marker from the export endpoint. A fresh verifier reproduced the exact value with owner, peer and denial controls.',
    'AC-284',
    'The peer response matches Alice’s baseline marker byte-for-byte. Wrong-object, protected-route and unauthenticated controls all deny.',
  ],
  [
    'Refresh token survives logout',
    'Session Security',
    'Eli Brooks',
    'Incomplete',
    '14:38',
    'The refresh endpoint minted a new session after logout. The revocation window and cleanup receipt are still unconfirmed.',
    'SN-283',
    'One replay succeeded and the next failed on a different edge node. A clean re-test is required before reporting.',
  ],
  [
    'One-time credit can be claimed twice',
    'Business Logic',
    'Nora Singh',
    'Candidate',
    '14:35',
    'Two concurrent claims added 50 credits to a single 25-credit entitlement. Independent verification is pending.',
    'BL-282',
    'The hunter captured 0 → 25 → 50 read-backs. The verifier lease has not run yet.',
  ],
  [
    'Search predicate looks injectable',
    'Input Handling',
    'Theo Park',
    'Rejected',
    '14:31',
    'The response row count differed for a boolean payload, but a harmless quoted string produced the same difference. The signal was not injection.',
    'IN-281',
    'True and false predicates differed only because of the tenant filter. The verifier rejected the candidate.',
  ],
  [
    'Approval gate accepts a peer decision',
    'Business Logic',
    'Eli Brooks',
    'Verified',
    '14:26',
    'A peer tenant approved a 25-unit request owned by Alder. The controller reset returned the state to pending after verification.',
    'BL-280',
    'Fresh owner and peer sessions read pending → approved → pending. A wrong-object control was denied.',
  ],
  [
    'Logout cleanup is unconfirmed',
    'Session Security',
    'Maya Chen',
    'Incomplete',
    '14:21',
    'The session was revoked, but the logout request timed out before the server-side row deletion was recorded.',
    'SN-279',
    'The session read-back denies access. The retention job has not confirmed that the row is gone.',
  ],
  [
    'Project member list crosses tenant boundary',
    'Access Control',
    'Nora Singh',
    'Candidate',
    '14:18',
    'A peer token listed the members of an Alder project. The shape matches the owner baseline; independent proof is queued.',
    'AC-278',
    'One project was tested. Other project routes have not been exercised under the peer session.',
  ],
  [
    'postMessage handler accepts any origin',
    'Client-Side',
    'Theo Park',
    'Rejected',
    '14:12',
    'The widget accepted a message from a foreign origin, but the only action it exposed was a redirect to the same page.',
    'CS-277',
    'The handler checks no origin. The message cannot read state or trigger a state change, so no protected effect was shown.',
  ],
  [
    'Stored message executes in support inbox',
    'Client-Side',
    'Maya Chen',
    'Candidate',
    '14:08',
    'A canary payload stored through the message API executed when a support agent opened the thread. The clean-profile replay is pending.',
    'CS-276',
    'The browser callback was recorded from the first session. A fresh verifier profile must reproduce it.',
  ],
  [
    'Replay warning maps to a duplicate',
    'Business Logic',
    'Eli Brooks',
    'Rejected',
    '13:58',
    'The second redeem response was a 409 duplicate warning, not a second grant. The credit balance stayed at 25.',
    'BL-275',
    'Authoritative balance read-back: 25 → 25. A 409 response alone is not a finding.',
  ],
  [
    'Template preview evaluates server-side input',
    'Input Handling',
    'Nora Singh',
    'Verified',
    '13:47',
    'The preview endpoint evaluated a template expression and returned the computed value. A separate verifier reproduced it with a fresh session.',
    'IN-274',
    'The marker is computed by the server, not echoed from the request. A quoted control returned the literal string.',
  ],
  [
    'Role check trusts the client claim',
    'Access Control',
    'Theo Park',
    'Candidate',
    '13:40',
    'A forged role field turned a 403 into a 200 on the admin settings route. The response did not yet contain privileged data.',
    'AC-273',
    'Mass-assignment surface. Impact depends on whether the role persists and grants a protected action.',
  ],
]
// Target asset for each finding endpoint. Grouped in the Asset Graph by origin host.
export const assetFor: Record<string, string> = {
  'AC-284': 'api.northstar.test',
  'SN-283': 'auth.northstar.test',
  'BL-282': 'partner.northstar.test',
  'IN-281': 'app.northstar.test',
  'BL-280': 'partner.northstar.test',
  'SN-279': 'auth.northstar.test',
  'AC-278': 'api.northstar.test',
  'CS-277': 'widgets.northstar.test',
  'CS-276': 'widgets.northstar.test',
  'BL-275': 'app.northstar.test',
  'IN-274': 'app.northstar.test',
  'AC-273': 'api.northstar.test',
}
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
    name: 'Object register',
    kind: 'Source',
    time: '12:14:08',
    by: 'Alder API',
    text: 'The object register assigns export exp_8f3c to Alder’s workspace.',
    fields: { object: 'exp_8f3c', workspace: 'Alder', owner_id: 'ORG-17' },
    x: 13,
    y: 16,
  },
  {
    id: 'E-022',
    name: 'Export response',
    kind: 'Source',
    time: '12:42:11',
    by: 'Peer session',
    text: 'Birch’s session received the full export, including the owner’s exact private marker.',
    fields: { object: 'exp_8f3c', workspace: 'Birch', session: 'bob@birch', marker: 'exact' },
    x: 13,
    y: 50,
  },
  {
    id: 'E-023',
    name: 'Access log',
    kind: 'Source',
    time: '12:46:05',
    by: 'Target log',
    text: 'The target log lists one peer request on the export route. No owner session was used.',
    fields: { object: 'exp_8f3c', session: 'bob@birch', status: '200', route: '/api/v2/exports/:id' },
    x: 13,
    y: 84,
  },
  {
    id: 'E-024',
    name: 'Ownership mismatch',
    kind: 'Check',
    time: '13:10:17',
    by: 'Maya Chen',
    text: 'The object register names Alder as owner; the response was returned to a Birch session.',
    fields: { object: 'exp_8f3c', register: 'Alder', response: 'Birch', match: 'false' },
    x: 38,
    y: 30,
  },
  {
    id: 'E-025',
    name: 'Canary match',
    kind: 'Check',
    time: '13:23:44',
    by: 'Maya Chen',
    text: 'The response carries the exact private marker from Alice’s baseline. Wrong-object, protected-route and unauthenticated controls deny.',
    fields: { object: 'exp_8f3c', marker: 'exact', controls: '3 denied', method: 'GET' },
    x: 38,
    y: 70,
  },
  {
    id: 'E-026',
    name: 'Protected effect verified',
    kind: 'Decision',
    time: '14:42:06',
    by: 'Maya Chen',
    text: cases[0].summary,
    fields: { case: 'IR-284', decision: 'Verified', effect: 'read', scope: 'cross-tenant' },
    x: 63,
    y: 50,
  },
  {
    id: 'E-027',
    name: 'Remediation queued',
    kind: 'Follow-up',
    time: '14:46:01',
    by: 'Verification lane',
    text: 'The fix is scoped to the export handler. A retest ticket is queued; this read finding created no persistent state.',
    fields: { finding: 'IR-284', fix: 'owner check', retest: 'queued' },
    x: 87,
    y: 30,
  },
  {
    id: 'E-028',
    name: 'Scope note',
    kind: 'Follow-up',
    time: '14:51:23',
    by: 'Maya Chen',
    text: 'The verification covers one export route and one object. Other export paths remain untested.',
    fields: { scope: '1 route', untested: 'other exports', review: 'open' },
    x: 87,
    y: 70,
  },
]
export const links = [
  [0, 3, 'Names the owner', 'The object register identifies Alder as the owning workspace.'],
  [1, 3, 'Names the session', 'The export response was returned to a Birch session.'],
  [1, 4, 'Carries the marker', 'The response contains the exact private marker from Alice’s baseline.'],
  [2, 4, 'Confirms the request', 'The access log lists the same peer session on the export route.'],
  [3, 5, 'Establishes a difference', 'Alder and Birch are distinct workspaces in the register.'],
  [4, 5, 'Confirms the effect', 'The marker match and controls establish a cross-tenant read.'],
  [5, 6, 'Queues remediation', 'The follow-up ticket cites the recorded decision.'],
  [5, 7, 'Limits the conclusion', 'The note narrows the decision to one route and one object.'],
].map(([a, b, label, text], i) => ({
  id: 'L-0' + (i + 1),
  a: nodes[Number(a)],
  b: nodes[Number(b)],
  label: String(label),
  text: String(text),
}))
export const series = ['Recon', 'Hunt', 'Verify']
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
const requests: [string, string, string, number, string][][] = [
  [
    ['GET', '/exports/:id', 'id=exp_8f3c', 200, 'alice'],
    ['GET', '/projects/:id', 'id=prj_4a1', 200, 'alice'],
    ['GET', '/admin/settings', '', 200, 'alice'],
    ['GET', '/widgets/config', '', 200, 'bob'],
    ['GET', '/auth/refresh', '', 401, 'unauth'],
  ],
  [
    ['GET', '/exports/:id', 'id=exp_8f3c', 200, 'bob'],
    ['GET', '/search', "q=' OR 1=1--", 200, 'alice'],
    ['POST', '/credits/claim', '{"entitlement":"one-time"}', 200, 'alice'],
    ['POST', '/approvals/:id', '{"decision":"approved"}', 200, 'bob'],
    ['GET', '/projects/:id', 'id=prj_4a1', 200, 'bob'],
    ['POST', '/templates/preview', 'template={{7*7}}', 200, 'alice'],
    ['GET', '/messages', 'thread=support-14', 200, 'bob'],
  ],
  [
    ['GET', '/exports/:id', 'control: owner', 200, 'alice'],
    ['GET', '/exports/:id', 'control: peer', 200, 'bob'],
    ['GET', '/exports/:id', 'control: unauth', 401, 'unauth'],
    ['GET', '/projects/:id', 'control: wrong object', 403, 'bob'],
    ['POST', '/approvals/:id', 'control: owner before', 200, 'alice'],
    ['GET', '/auth/logout', '', 204, 'alice'],
  ],
]
export const activity = bins
  .flatMap(({ start, values }, i) =>
    values.flatMap((v, k) =>
      Array.from({ length: v }, (_, j) => {
        const [method, path, payload, status, persona] = requests[k][(j + i) % requests[k].length]
        return {
          id: 'IX-' + (10000 + 100 * i + 30 * k + j),
          source: series[k],
          bucket: start,
          time: clock(i * 5 + (j % 5)) + ':' + String((j * 11 + k * 7 + i) % 60).padStart(2, '0'),
          title: method + ' ' + path + (payload ? ' · ' + payload : ''),
          method,
          path,
          payload,
          status,
          persona,
        }
      }),
    ),
  )
  .sort((a, b) => b.time.localeCompare(a.time) || a.id.localeCompare(b.id))
