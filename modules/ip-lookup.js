// IP lookup: RDAP ownership (via rdap.org -> ARIN/RIPE/APNIC/LACNIC/AFRINIC) + reverse DNS via DoH,
// plus routing (announcing AS, prefix, RPKI) from RIPEstat and a Tor relay / exit flag from Onionoo.
import { routing, torRelay, RPKI_STATUS } from '../js/routing.js';
import { rdap, doh, reverseName, vcard, entityByRole, allEntities, eventDate } from '../js/net.js';
import { el, factCard, factGrid, detailsTable, rawJson, mono, fmtDate, errorCallout, callout, extLink, list } from '../js/ui.js';
import { ipScope } from '../js/detect.js';

export default {
  id: 'ip-lookup',
  name: 'IP lookup',
  icon: 'server',
  accepts: ['ip'],
  summary: 'Who owns an IP: organisation, network range, country and abuse contact (RDAP), reverse DNS, who announces it on the internet today (with RPKI), and whether it is a Tor relay.',
  source: 'RDAP via rdap.org · reverse DNS via DNS-over-HTTPS · routing via RIPEstat · Tor via Onionoo',

  async render(q, { body, setStatus }) {
    const ip = q.ip;
    const scope = ipScope(ip);
    if (scope) {
      setStatus('unknown', 'Not public');
      body.append(callout('unknown', `${ip} is a ${scope} address`, 'It is not routed on the public internet, so there is no public owner or reputation to look up. If it appears in logs, look at your own network.'));
      return { facts: [['IP address', ip], ['Scope', `${scope} (not publicly routed)`]] };
    }

    const [r, ptr, rt, tor] = await Promise.allSettled([rdap('ip', ip), doh(reverseName(ip), 'PTR'), routing(ip), torRelay(ip)]);
    const net = routeView(ip, rt, tor);
    const names = ptr.status === 'fulfilled' ? ptr.value.answers.map((a) => a.data.replace(/\.$/, '')) : [];

    if (r.status === 'rejected') {
      setStatus('unknown', 'Unavailable');
      body.append(errorCallout(r.reason, `https://client.rdap.org/?type=ip&object=${encodeURIComponent(ip)}`, 'Try the RDAP web client'));
      if (names.length) body.append(detailsTable('Reverse DNS', [['PTR', list(names, true)]]));
      body.append(...net.nodes);
      if (net.status) setStatus(net.status, net.statusText);
      return { facts: [['IP address', ip], ['RDAP', 'Unavailable'], ['Reverse DNS (PTR)', names], ...net.facts] };
    }

    const d = r.value;
    const registrant = entityByRole(d, 'registrant') || allEntities(d)[0];
    const reg = vcard(registrant);
    const abuseEnt = entityByRole(d, 'abuse');
    const abuse = vcard(abuseEnt);
    const cidrs = (d.cidr0_cidrs || []).map((c) => `${c.v4prefix || c.v6prefix}/${c.length}`);
    const range = d.startAddress && d.endAddress ? `${d.startAddress} – ${d.endAddress}` : null;
    const registered = eventDate(d, 'registration');
    const changed = eventDate(d, 'last changed');
    const server = (d.port43 || (d.links || []).find((l) => l.rel === 'self')?.href || '').replace(/^https?:\/\/([^/]+).*$/, '$1');
    const org = reg.org || reg.name || d.name || '—';
    const country = d.country || reg.country || null;

    // No reputation score is available without an API key (see issue #6), so the status stays "Unknown".
    // A Tor exit or an RPKI-invalid route raises it to Caution.
    setStatus(net.status || 'unknown', net.statusText || 'Not scored');

    body.append(factGrid(
      factCard({ label: 'Owner', figure: org, small: true, caption: d.name && d.name !== org ? `Network name ${d.name}` : (registrant?.handle ? `Handle ${registrant.handle}` : null) }),
      factCard({ label: 'Network', figure: cidrs[0] || range || '—', mono: true, small: true, caption: cidrs.length > 1 ? `${cidrs.length} prefixes` : (d.type || null) }),
      factCard({ label: 'Country', figure: country || '—', small: !!country && country.length > 3, caption: country ? 'Registered country of the network owner. The server itself can be elsewhere.' : 'Not listed in the registry record.' }),
      factCard({ label: 'Reverse DNS', figure: names[0] || 'None', mono: !!names[0], small: true, status: names.length ? 'low' : 'unknown', statusText: names.length ? 'Has PTR' : 'No PTR', caption: names.length > 1 ? `+${names.length - 1} more` : (names.length ? null : 'Many servers have no reverse name; that alone is not suspicious.') }),
    ));

    body.append(detailsTable('Registration details', [
      ['IP address', mono(ip)],
      ['Network range', range ? mono(range) : null],
      ['CIDR', list(cidrs, true)],
      ['Network name', d.name],
      ['Handle', d.handle ? mono(d.handle) : null],
      ['Organisation', org],
      ['Address', reg.address],
      ['Country', country],
      ['Abuse contact', abuse.email ? el('a', { href: `mailto:${abuse.email}` }, abuse.email) : null],
      ['Abuse phone', abuse.tel],
      ['Registered', fmtDate(registered)],
      ['Last changed', fmtDate(changed)],
      ['Allocation type', d.type],
      ['Reverse DNS (PTR)', list(names, true)],
      ['RDAP server', server || null],
    ], el('div', { class: 'card-foot' }, rawJson('View raw RDAP response', d), extLink(`https://client.rdap.org/?type=ip&object=${encodeURIComponent(ip)}`, 'Open in RDAP client'))));
    body.append(...net.nodes);

    return {
      facts: [
        ['IP address', ip], ['Owner', org], ['Network name', d.name], ['Network range', range], ['CIDR', cidrs],
        ['Country', country], ['Abuse contact', abuse.email], ['Registered', fmtDate(registered)], ['Last changed', fmtDate(changed)],
        ['Reverse DNS (PTR)', names], ['RDAP server', server || null], ...net.facts,
      ],
      raw: d,
    };
  },
};

const RPKI_TEXT = { valid: 'RPKI valid', unknown: 'No ROA', invalid: 'RPKI invalid' };
const fmtSeen = (s) => (s ? `${s.replace(' ', ' at ').slice(0, 19)} UTC` : null);

/** Routing and Tor cards. Each source fails on its own without breaking the rest of IP lookup. */
function routeView(ip, rt, tor) {
  const nodes = []; const facts = []; let status = null; let statusText = null;
  const ripe = `https://stat.ripe.net/app/${encodeURIComponent(ip)}`;
  const metrics = `https://metrics.torproject.org/rs.html#search/${encodeURIComponent(ip)}`;
  const cards = [];
  const rows = [];

  if (rt.status === 'fulfilled' && rt.value.announced) {
    const v = rt.value; const o = v.asns[0];
    const rpkiStatus = v.rpki ? RPKI_STATUS[v.rpki] : null;
    cards.push(factCard({ label: 'Announced by', figure: `AS${o.asn}`, mono: true, small: true, caption: [o.holder, v.asns.length > 1 ? `+${v.asns.length - 1} more origin AS` : null].filter(Boolean).join(' · ') || null }));
    cards.push(factCard({ label: 'Announced prefix', figure: v.prefix, mono: true, small: true, status: rpkiStatus, statusText: v.rpki ? RPKI_TEXT[v.rpki] : null,
      caption: v.rpki === 'invalid' ? 'This route does not match its RPKI record. It could be a misconfiguration or a hijack.'
        : v.rpki === 'unknown' ? 'No RPKI record (ROA) covers this route, so it cannot be checked. Common, not suspicious on its own.'
          : v.rpki === 'valid' ? 'The route matches its signed RPKI record.' : 'RPKI check unavailable right now.' }));
    rows.push(['Origin AS', list(v.asns.map((a) => el('span', {}, mono(`AS${a.asn}`), a.holder ? ` ${a.holder} ` : ' ', extLink(`https://bgp.tools/as/${a.asn}`, 'bgp.tools'))))],
      ['Announced prefix', mono(v.prefix)], ['RPKI', v.rpki ? RPKI_TEXT[v.rpki] : 'Unavailable']);
    facts.push(['Origin AS', v.asns.map((a) => `AS${a.asn}${a.holder ? ` ${a.holder}` : ''}`)], ['Announced prefix', v.prefix], ['RPKI', v.rpki ? RPKI_TEXT[v.rpki] : 'Unavailable']);
    if (v.rpki === 'invalid') { status = 'caution'; statusText = 'RPKI invalid'; }
  } else if (rt.status === 'fulfilled') {
    cards.push(factCard({ label: 'Announced by', figure: 'Not announced', small: true, status: 'unknown', statusText: 'No route', caption: 'Nobody announces this address on the internet right now. Common for unused space.' }));
    rows.push(['Routing', 'Not announced']);
    facts.push(['Routing', 'Not announced']);
  } else {
    cards.push(factCard({ label: 'Announced by', figure: 'Unavailable', small: true, caption: 'RIPEstat did not answer. Try again, or open it on RIPEstat.' }));
    rows.push(['Routing', 'Unavailable']);
    facts.push(['Routing', 'Unavailable']);
  }

  if (tor.status === 'fulfilled') {
    const t = tor.value;
    const seen = fmtSeen(t.lastSeen);
    if (t.kind === 'exit') {
      cards.push(factCard({ label: 'Tor', figure: 'Tor exit relay', small: true, status: 'caution', statusText: 'Tor exit', caption: `Traffic from here is anonymised Tor traffic, so the real sender is hidden.${seen ? ` Last seen ${seen}.` : ''}` }));
      if (!status) { status = 'caution'; statusText = 'Tor exit'; }
    } else if (t.kind === 'relay') {
      cards.push(factCard({ label: 'Tor', figure: 'Tor relay', small: true, status: 'unknown', statusText: 'Not an exit', caption: `Relays pass Tor traffic along but do not send it out to websites.${seen ? ` Last seen ${seen}.` : ''}` }));
    } else {
      cards.push(factCard({ label: 'Tor', figure: 'Not a Tor relay', small: true, caption: 'Not in the Tor Project\'s relay list.' }));
    }
    const label = { exit: 'Tor exit relay', relay: 'Tor relay (not an exit)', none: 'Not a Tor relay' }[t.kind];
    rows.push(['Tor', t.relays.length ? el('span', {}, `${label}: `, t.relays.slice(0, 3).map((r) => r.nickname).filter(Boolean).join(', '), seen ? ` · last seen ${seen}` : '') : label]);
    facts.push(['Tor', label + (seen ? ` (last seen ${seen})` : '')]);
  } else {
    cards.push(factCard({ label: 'Tor', figure: 'Unavailable', small: true, caption: 'The Tor relay list did not answer. Try Tor Metrics instead.' }));
    rows.push(['Tor', 'Unavailable']);
    facts.push(['Tor', 'Unavailable']);
  }

  const grid = factGrid(...cards);
  grid.dataset.part = 'route-tor';
  nodes.push(grid);
  nodes.push(detailsTable('Routing and Tor', rows, el('div', { class: 'card-foot' }, extLink(ripe, 'Open on RIPEstat'), extLink(metrics, 'Search Tor Metrics'))));
  return { nodes, facts, status, statusText };
}
