// Software support: is this product version still getting security updates?
import { el, callout, extLink, pill, loading, announce, copyButton, mono, fmtNum } from '../js/ui.js';
import { eol, EOL_SITE, searchProducts, resolveProduct, matchVersion, supportStatus } from '../js/eol.js';
import { melbourneDay } from '../js/kev.js';
import { formatDate } from '../js/changelog-data.js';

const day = (s) => (s ? formatDate(s) : 'Not given');
const PAGE = 10;
const POPULAR = [['PHP', '8.1'], ['Ubuntu', '24.04'], ['Windows', ''], ['Python', '3.13']];

function phaseText(p, ended) {
  if (p.from) return day(p.from);
  if (p.invalid) return 'Unknown';
  return p.isEnd === true ? ended : 'Not given';
}

function summary(p, r, s) {
  return [
    `${p.label} ${r.label}: ${s.text}`,
    `Released: ${day(r.releaseDate)}`,
    `${p.labels.active} ends: ${phaseText(r.active, 'Ended (date not given)')}`,
    `End of life: ${phaseText(r.eol, 'Ended (date not given)')}`,
    ...(r.extended.from ? [`${p.labels.extended} ends: ${day(r.extended.from)}`] : []),
    `Latest release: ${r.latest || 'Not given'}${r.latestDate ? ` (${day(r.latestDate)})` : ''}`,
    `Source: ${EOL_SITE}${p.name}`,
  ].join('\n');
}

function selectedCard(p, r, today) {
  const s = supportStatus(r, today);
  const rows = [
    ['Released', day(r.releaseDate)],
    [`${p.labels.active} ends`, phaseText(r.active, 'Ended (date not given)')],
    ['End of life', r.eol.from ? day(r.eol.from)
      : r.eol.isEnd === true ? 'Ended (date not given)'
        : s.level === 'unknown' ? 'Unknown' : 'No date announced'],
    r.extended.from || r.extended.isEnd === true
      ? [`${p.labels.extended} ends`, phaseText(r.extended, 'Ended (date not given)')] : null,
    ['Latest release', r.latest ? (r.latestLink ? extLink(r.latestLink, r.latest) : mono(r.latest)) : 'Not given'],
    r.latestDate ? ['Latest release date', day(r.latestDate)] : null,
  ].filter(Boolean);
  return el('article', { class: 'card eol-selected', id: 'eol-selected', 'data-status': s.level },
    el('div', { class: 'kev-top eol-title' },
      el('h3', { class: 'card-title', tabindex: '-1' }, `${p.label} ${r.label}`), pill(s.level, s.text)),
    el('p', {}, s.detail),
    el('dl', { class: 'eol-facts' }, rows.map(([k, v]) => el('div', {}, el('dt', {}, k), el('dd', {}, v)))),
    el('div', { class: 'link-row' }, copyButton(() => summary(p, r, s), 'Copy support summary', 'Copy summary')));
}

export default {
  id: 'software-support',
  name: 'Software support',
  icon: 'clock',
  accepts: [],
  inputs: ['Product', 'Version'],
  summary: 'Check whether your software still gets security updates, and see when support ends.',
  source: 'endoflife.date · open-source release lifecycle data',

  panel(body) {
    let products = null;
    let seq = 0;
    const product = el('input', {
      id: 'eol-product', class: 'bulk-search', type: 'search', autocomplete: 'off', spellcheck: 'false',
      autocapitalize: 'off', maxlength: '120', placeholder: 'Try PHP, Ubuntu or Windows', 'aria-describedby': 'eol-product-hint',
    });
    const version = el('input', {
      id: 'eol-version', class: 'bulk-search', type: 'text', autocomplete: 'off', spellcheck: 'false',
      autocapitalize: 'off', maxlength: '120', placeholder: 'e.g. 8.1 or 8.1.30', 'aria-describedby': 'eol-version-hint',
    });
    const productHint = el('p', { class: 'caption', id: 'eol-product-hint' }, 'Search by product name. Loading the product list…');
    const suggestions = el('div', { class: 'eol-suggestions', id: 'eol-suggestions', hidden: true });
    const out = el('div', { class: 'section-stack eol-out', id: 'eol-out' });

    const quick = el('div', { class: 'sample-row', id: 'eol-quick' },
      POPULAR.map(([p, v]) => el('button', {
        type: 'button', class: 'chip chip-sample',
        onclick: () => { product.value = p; version.value = v; hideSuggestions(); check(); },
      }, v ? `${p} ${v}` : p)));

    const form = el('form', { class: 'card enc-card', id: 'eol-form', onsubmit: (e) => { e.preventDefault(); hideSuggestions(); check(); } },
      el('div', { class: 'kev-filters' },
        el('div', { class: 'kev-field kev-field-search' }, el('label', { for: 'eol-product', class: 'label' }, 'Product'), product),
        el('div', { class: 'kev-field' }, el('label', { for: 'eol-version', class: 'label' }, 'Version (optional)'), version)),
      productHint,
      suggestions,
      el('p', { class: 'caption', id: 'eol-version-hint' }, 'Leave the version empty to see every release cycle. You can also type both together, like PHP 8.1.'),
      el('div', { class: 'kev-options' },
        el('button', { type: 'submit', class: 'btn btn-primary', id: 'eol-check' }, 'Check support'),
        el('div', { class: 'samples' }, el('span', { class: 'caption' }, 'Try'), quick)),
      el('p', { class: 'caption' }, 'Product searches stay in your browser. Only the product you check is sent to endoflife.date; the version never leaves your browser.'));

    const note = el('p', { class: 'caption' },
      'These are the dates listed by endoflife.date. Commercial or distribution-specific extended support can differ from the upstream date. Data: ',
      extLink('https://github.com/endoflife-date/endoflife.date', 'endoflife.date'));

    body.append(form, out, note);

    function hideSuggestions() { suggestions.hidden = true; suggestions.replaceChildren(); }

    function showSuggestions() {
      if (!products || !product.value.trim()) { hideSuggestions(); return; }
      const matches = searchProducts(products, product.value);
      if (!matches.length) {
        suggestions.replaceChildren(el('p', { class: 'caption' }, 'No matching products yet. Try a shorter name.'));
      } else {
        suggestions.replaceChildren(
          el('div', { class: 'sample-row', role: 'group', 'aria-label': 'Matching products' },
            matches.slice(0, 6).map((p) => el('button', {
              type: 'button', class: 'chip', 'data-product': p.name,
              onclick: () => choose(p),
            }, p.label))),
          matches.length > 6 ? el('p', { class: 'caption' }, `Showing 6 of ${fmtNum(matches.length)} products. Keep typing to narrow it down.`) : '');
      }
      suggestions.hidden = false;
    }

    function choose(p) {
      const resolved = resolveProduct(products, product.value);
      if (resolved.kind === 'found' && resolved.product.name === p.name && resolved.version && !version.value.trim()) {
        version.value = resolved.version;
      }
      product.value = p.label;
      hideSuggestions();
      version.focus();
    }

    function edited() {
      seq++;
      out.replaceChildren();
      out.setAttribute('aria-busy', 'false');
    }
    product.addEventListener('input', () => { edited(); showSuggestions(); });
    version.addEventListener('input', edited);

    function unknown(title, text, ...extra) {
      return el('div', { id: 'eol-unknown', 'data-status': 'unknown' }, callout('unknown', title, text, ...extra));
    }

    function failure(err, retry) {
      out.replaceChildren(callout('unknown', 'Software support unavailable', err?.message || 'Something went wrong.',
        el('div', { class: 'link-row' },
          el('button', { type: 'button', class: 'btn btn-secondary', id: 'eol-retry', onclick: retry }, 'Try again'),
          extLink(EOL_SITE, 'Open endoflife.date', { button: true }))));
      announce('Software support unavailable');
    }

    async function getProducts(force = false) {
      products = await eol.products({ force });
      productHint.textContent = `Search ${fmtNum(products.length)} products by name.`;
      return products;
    }

    async function check(force = false) {
      const mine = ++seq;
      out.setAttribute('aria-busy', 'true');
      out.replaceChildren(loading('Checking whether your software is still on the guest list…'));
      try {
        const list = await getProducts(force && !products);
        if (mine !== seq) return;
        const resolved = resolveProduct(list, product.value);
        if (resolved.kind === 'empty') {
          out.replaceChildren(unknown('Unknown product', 'Enter a product name, or pick one of the examples above.'));
          return;
        }
        if (resolved.kind !== 'found') {
          const choices = resolved.matches.slice(0, 10);
          out.replaceChildren(unknown(
            resolved.kind === 'ambiguous' ? 'Unknown: several products match' : 'Unknown product',
            resolved.kind === 'ambiguous' ? 'Choose the product you mean.' : 'endoflife.date has no product by that name. Even the help desk shrugs sometimes. Try another name.',
            choices.length ? el('div', { class: 'sample-row eol-choices' }, choices.map((p) => el('button', {
              type: 'button', class: 'chip', onclick: () => { product.value = p.label; check(); },
            }, p.label))) : null));
          announce('Unknown product');
          return;
        }
        const data = await eol.product(resolved.product.name, { force });
        if (mine !== seq) return;
        const v = version.value.trim() || resolved.version || '';
        render(data, v);
      } catch (err) {
        if (mine === seq) failure(err, () => check(true));
      } finally {
        if (mine === seq) out.setAttribute('aria-busy', 'false');
      }
    }

    function render(p, v) {
      const today = melbourneDay();
      const m = matchVersion(p.releases, v);
      const selected = m.kind === 'found' ? m.matches[0] : null;
      const nodes = [];
      if (selected) nodes.push(selectedCard(p, selected, today));
      else if (m.kind === 'ambiguous') {
        nodes.push(unknown('Unknown: choose a release cycle',
          `"${v}" matches ${fmtNum(m.matches.length)} release cycles of ${p.label}. Pick one below to see its support status.`));
      } else if (m.kind === 'none') {
        nodes.push(unknown('Unknown version',
          `No release cycle of ${p.label} matches "${v}". Check the version or choose a cycle below.`));
      }

      const others = p.releases.filter((r) => r !== selected);
      const first = m.kind === 'ambiguous' ? m.matches : [];
      const ordered = [...first, ...others.filter((r) => !first.includes(r))];
      let limit = Math.max(PAGE, Math.min(first.length, 30));
      const list = el('ul', { class: 'plain', id: 'eol-list' });
      const more = el('button', { type: 'button', class: 'btn btn-secondary', id: 'eol-more', onclick: () => {
        const before = list.children.length;
        limit += PAGE;
        paint();
        const next = list.children[before]?.querySelector('button');
        if (next) next.focus();
      } }, `Show ${PAGE} more release cycles`);

      function paint() {
        list.replaceChildren(...ordered.slice(0, limit).map((r) => {
          const s = supportStatus(r, today);
          return el('li', { class: 'eol-cycle', 'data-cycle': r.name },
            el('div', { class: 'eol-cycle-name' },
              el('button', {
                type: 'button', class: 'eol-pick', 'aria-label': `Check ${p.label} ${r.label}`,
                onclick: () => {
                  product.value = p.label;
                  version.value = r.name;
                  render(p, r.name);
                  out.querySelector('#eol-selected h3')?.focus();
                },
              }, r.label)),
            el('div', {}, pill(s.level, s.text)),
            el('dl', { class: 'eol-cycle-dates' },
              el('div', {}, el('dt', {}, 'Released'), el('dd', {}, day(r.releaseDate))),
              el('div', {}, el('dt', {}, 'End of life'), el('dd', {}, phaseText(r.eol, 'Ended'))),
              el('div', {}, el('dt', {}, 'Latest release'), el('dd', {}, r.latest || 'Not given'))));
        }));
        more.hidden = list.children.length >= ordered.length;
      }

      if (ordered.length || !selected) {
        nodes.push(el('article', { class: 'card eol-all' },
          el('h3', { class: 'card-title' }, selected ? `Other ${p.label} release cycles` : `${p.label} release cycles`),
          p.versionCommand ? el('p', { class: 'caption' }, 'Check your installed version with ', mono(p.versionCommand)) : null,
          ordered.length ? list : el('p', { class: 'caption' }, 'endoflife.date lists no release cycles for this product.'),
          el('div', { class: 'kev-more' }, more)));
      }
      nodes.push(el('div', { class: 'link-row' },
        el('button', { type: 'button', class: 'btn btn-secondary btn-sm', id: 'eol-refresh', onclick: () => check(true) }, 'Refresh'),
        extLink(`${EOL_SITE}${encodeURIComponent(p.name)}`, `${p.label} on endoflife.date`),
        p.policy ? extLink(p.policy, 'Vendor release policy') : null));
      out.replaceChildren(...nodes);
      paint();
      announce(selected ? `${p.label} ${selected.label}: ${supportStatus(selected, today).text}` : `Showing ${p.label} release cycles`);
    }

    getProducts().then(() => {
      if (product.value.trim() && document.activeElement === product) showSuggestions();
    }).catch((err) => {
      productHint.textContent = 'The product list could not be loaded.';
      if (seq === 0) failure(err, () => {
        if (product.value.trim()) check(true);
        else {
          out.replaceChildren(loading('Loading the product list…'));
          getProducts(true).then(() => out.replaceChildren()).catch((e) => failure(e, () => check(true)));
        }
      });
    });
  },
};
