import React, {useEffect, useMemo, useRef, useState} from 'react';
import Link from '@docusaurus/Link';
import useBaseUrl from '@docusaurus/useBaseUrl';
import styles from './styles.module.css';

function score(entry, query) {
  const tokens = query.toLocaleLowerCase().split(/\s+/).filter(Boolean);
  const title = entry.title.toLocaleLowerCase();
  const headings = entry.headings.join(' ').toLocaleLowerCase();
  const description = entry.description.toLocaleLowerCase();
  const terms = entry.terms.toLocaleLowerCase();

  return tokens.reduce((total, token) => {
    if (title.includes(token)) return total + 12;
    if (headings.includes(token)) return total + 6;
    if (description.includes(token)) return total + 4;
    return terms.includes(token) ? total + 1 : -10;
  }, 0);
}

export default function SearchNavbarItem() {
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState('');
  const [entries, setEntries] = useState([]);
  const [failed, setFailed] = useState(false);
  const inputRef = useRef(null);
  const indexUrl = useBaseUrl('/search-index.json');

  useEffect(() => {
    function onKeyDown(event) {
      if (event.key === '/' && !['INPUT', 'TEXTAREA'].includes(document.activeElement?.tagName)) {
        event.preventDefault();
        setOpen(true);
      }
      if (event.key === 'Escape') setOpen(false);
    }

    document.addEventListener('keydown', onKeyDown);
    return () => document.removeEventListener('keydown', onKeyDown);
  }, []);

  useEffect(() => {
    if (!open) return;
    inputRef.current?.focus();
    if (entries.length || failed) return;

    fetch(indexUrl)
      .then((response) => {
        if (!response.ok) throw new Error(`Search index returned ${response.status}`);
        return response.json();
      })
      .then(setEntries)
      .catch(() => setFailed(true));
  }, [entries.length, failed, indexUrl, open]);

  const results = useMemo(() => {
    const normalized = query.trim();
    if (!normalized) return entries.slice(0, 6);
    return entries
      .map((entry) => ({entry, value: score(entry, normalized)}))
      .filter(({value}) => value > 0)
      .sort((a, b) => b.value - a.value || a.entry.title.localeCompare(b.entry.title))
      .slice(0, 8)
      .map(({entry}) => entry);
  }, [entries, query]);

  return (
    <div className={styles.search}>
      <button
        type="button"
        className={styles.trigger}
        aria-label="Search documentation"
        aria-expanded={open}
        onClick={() => setOpen(true)}
      >
        <span>Search</span>
        <kbd>/</kbd>
      </button>
      {open && (
        <div className={styles.backdrop} role="presentation" onMouseDown={() => setOpen(false)}>
          <section
            className={styles.dialog}
            role="dialog"
            aria-modal="true"
            aria-label="Search documentation"
            onMouseDown={(event) => event.stopPropagation()}
          >
            <div className={styles.inputRow}>
              <input
                ref={inputRef}
                type="search"
                value={query}
                onChange={(event) => setQuery(event.target.value)}
                placeholder="Search commands, checks, and guides…"
                aria-label="Search query"
              />
              <button type="button" onClick={() => setOpen(false)} aria-label="Close search">Esc</button>
            </div>
            <div className={styles.results} aria-live="polite">
              {failed && <p className={styles.empty}>Search is temporarily unavailable.</p>}
              {!failed && entries.length === 0 && <p className={styles.empty}>Loading search index…</p>}
              {!failed && entries.length > 0 && results.length === 0 && (
                <p className={styles.empty}>No results for “{query}”.</p>
              )}
              {results.map((entry) => (
                <Link key={entry.route} to={entry.route} className={styles.result} onClick={() => setOpen(false)}>
                  <strong>{entry.title}</strong>
                  {entry.description && <span>{entry.description}</span>}
                </Link>
              ))}
            </div>
            <div className={styles.hint}>Search runs entirely in this browser.</div>
          </section>
        </div>
      )}
    </div>
  );
}
