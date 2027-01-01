// Module registry. To add a tool: create modules/<id>.js exporting the module object, then add one line below.
//
// Module contract:
//   id       unique slug, used in the URL (#q=...&tool=<id>)
//   name     sidebar label
//   icon     a key from js/icons.js (Lucide outline icon)
//   accepts  which targets it understands: 'ip' | 'domain' | 'url' | 'hash' | 'cve' | 'ghsa'
//            (a URL also yields its host's ip/domain; an email yields its domain)
//   summary  one line for the home screen
//   source   data source caption shown on the result section
//   render(q, { body, setStatus }) async; append result cards to body; setStatus('low'|'unknown'|'caution'|'high', text)
//            and return { facts: [[label, value], ...], raw? } with plain-text key facts for Copy as Markdown / Download JSON
//            (js/export.js). Return facts on error paths too.
//
// Standalone tools that work on pasted text or files instead of the smart input use accepts: [] and provide:
//   inputs   labels for the home screen, e.g. ['Text', 'File']
//   panel(body, { go })  build the tool UI once into body; go(value, toolId) opens a lookup in another tool

import ipLookup from '../modules/ip-lookup.js';
import bulkIp from '../modules/bulk-ip.js';
import openPorts from '../modules/open-ports.js';
import blocklists from '../modules/blocklists.js';
import cveLookup from '../modules/cve-lookup.js';
import kevFeed from '../modules/kev-feed.js';
import softwareSupport from '../modules/software-support.js';
import domainLookup from '../modules/domain-lookup.js';
import dnsEmail from '../modules/dns-email.js';
import certificates from '../modules/certificates.js';
import reputation from '../modules/reputation.js';
import breachCheck from '../modules/breach-check.js';
import encoding from '../modules/encoding.js';
import emailHeaders from '../modules/email-headers.js';
import iocExtract from '../modules/ioc-extract.js';
import packageVulns from '../modules/package-vulns.js';

export const MODULES = [
  ipLookup,
  bulkIp,
  openPorts,
  blocklists,
  cveLookup,
  kevFeed,
  softwareSupport,
  packageVulns,
  domainLookup,
  dnsEmail,
  certificates,
  reputation,
  emailHeaders,
  iocExtract,
  encoding,
  breachCheck,
];

/** Targets a parsed query provides. */
export function targetsOf(q) {
  const t = new Set();
  if (q.ip) t.add('ip');
  if (q.domain) t.add('domain');
  if (q.type === 'url') t.add('url');
  if (q.type === 'hash') t.add('hash');
  if (q.type === 'cve') t.add('cve');
  if (q.type === 'ghsa') t.add('ghsa');
  return t;
}

export function modulesFor(q) {
  const t = targetsOf(q);
  return MODULES.filter((m) => m.accepts.some((a) => t.has(a)));
}
