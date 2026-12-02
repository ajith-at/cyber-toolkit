// Renders the in-app feature list & changelog view (#changelog) and fills link labels.
import { el } from './ui.js';
import { BUILD, FEATURES, CHANGELOG, changelogLabel, formatDate } from './changelog-data.js';

export { BUILD, changelogLabel } from './changelog-data.js';

export function applyChangelogLinks(root = document) {
  for (const a of root.querySelectorAll('[data-changelog-link]')) {
    a.setAttribute('href', '#changelog');
    const slot = a.querySelector('[data-changelog-label]');
    if (slot) slot.textContent = changelogLabel();
  }
}

export function changelogView() {
  return el('div', { class: 'changelog', id: 'changelog-view' },
    el('p', { class: 'changelog-back' }, el('a', { href: '#' }, 'Back to tools')),
    el('section', { class: 'card', 'aria-labelledby': 'features-title' },
      el('h2', { id: 'features-title', class: 'card-title' }, 'Feature list'),
      el('p', { class: 'caption changelog-lead' }, 'A browser-only toolkit. Lookups go straight to public sources. No accounts and no API keys.'),
      ...FEATURES.map((group) => el('div', { class: 'feature-group' },
        el('h3', {}, group.title),
        el('ul', {}, ...group.items.map((item) => el('li', {}, item))))),
    ),
    el('section', { class: 'card', 'aria-labelledby': 'changes-title' },
      el('h2', { id: 'changes-title', class: 'card-title' }, 'Changelog'),
      el('p', { class: 'caption changelog-lead' }, `Each shipped update has a build number. This is build #${BUILD}.`),
      el('ol', { class: 'change-list' }, ...CHANGELOG.map(changeItem))),
  );
}

function changeItem(entry) {
  const prs = [].concat(entry.pr || []);
  const links = [];
  prs.forEach((n, i) => {
    if (i) links.push(el('span', {}, ' \u00b7 '));
    links.push(el('a', {
      href: `https://github.com/ajith-at/cyber-toolkit/pull/${n}`,
      target: '_blank',
      rel: 'noopener noreferrer',
    }, `PR #${n}`));
  });
  return el('li', { class: 'change', 'data-build': String(entry.build) },
    el('div', { class: 'change-meta' },
      el('span', { class: 'change-build' }, `Build #${entry.build}`),
      el('time', { class: 'caption change-date', datetime: entry.date }, formatDate(entry.date))),
    el('div', { class: 'change-body' },
      el('p', {}, entry.summary),
      links.length ? el('p', { class: 'change-links' }, ...links) : null));
}
