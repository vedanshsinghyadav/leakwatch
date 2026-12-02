import { useMemo, useState } from 'react';
import { ExternalLink, Search, ShieldCheck } from 'lucide-react';
import type { RuleCatalogItem } from '../types/leakwatch';
import { SeverityBadge } from './Badges';

interface RulesCatalogPanelProps {
  rules: RuleCatalogItem[];
  loading?: boolean;
}

export function RulesCatalogPanel({ rules, loading = false }: RulesCatalogPanelProps) {
  const [query, setQuery] = useState('');
  const [categoryFilter, setCategoryFilter] = useState<string>('ALL');

  const categories = useMemo(() => {
    const set = new Set<string>();
    for (const r of rules) set.add(r.category);
    return ['ALL', ...Array.from(set).sort()];
  }, [rules]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return rules.filter((r) => {
      if (categoryFilter !== 'ALL' && r.category !== categoryFilter) return false;
      if (!q) return true;
      return (
        r.name.toLowerCase().includes(q) ||
        r.provider.toLowerCase().includes(q) ||
        r.rule_id.toLowerCase().includes(q) ||
        r.blast_radius.toLowerCase().includes(q)
      );
    });
  }, [rules, query, categoryFilter]);

  if (loading) {
    return (
      <div className="space-y-3 rounded-2xl border border-[#E4E4E7] bg-white p-5">
        {Array.from({ length: 4 }).map((_, i) => (
          <div key={i} className="h-14 animate-pulse rounded-xl bg-[#F4F4F5]" />
        ))}
      </div>
    );
  }

  return (
    <section
      aria-label="Built-in detection rules catalog"
      className="rounded-2xl border border-[#E4E4E7] bg-white p-5"
    >
      <div className="flex flex-col gap-3 border-b border-[#E4E4E7] pb-4 lg:flex-row lg:items-center lg:justify-between">
        <div>
          <h2 className="flex items-center gap-2 text-sm font-semibold text-[#09090B]">
            <ShieldCheck className="h-4 w-4 text-[#2559ED]" aria-hidden="true" />
            Built-In Detection Rules ({rules.length})
          </h2>
          <p className="mt-0.5 text-xs text-[#71717B]">
            Provider signatures, Shannon entropy thresholds, and blast-radius classifications active on every scan
          </p>
        </div>

        <div className="relative w-full lg:w-72">
          <Search
            className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#71717B]"
            aria-hidden="true"
          />
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter rules by provider or name..."
            aria-label="Search detection rules"
            className="w-full rounded-full border border-[#E4E4E7] bg-[#FAFAFA] py-1.5 pl-8 pr-3 text-xs text-[#09090B] placeholder-[#71717B] focus:border-[#2559ED] focus:bg-white focus:outline-none"
          />
        </div>
      </div>

      <div className="mt-3 flex flex-wrap gap-1.5">
        {categories.map((cat) => {
          const active = categoryFilter === cat;
          return (
            <button
              key={cat}
              type="button"
              onClick={() => setCategoryFilter(cat)}
              className={`cursor-pointer rounded-full border px-3 py-1 text-[11px] font-medium transition-colors ${
                active
                  ? 'border-[#09090B] bg-[#09090B] text-white'
                  : 'border-[#E4E4E7] bg-[#FAFAFA] text-[#52525C] hover:border-[#09090B]/30 hover:text-[#09090B]'
              }`}
            >
              {cat === 'ALL' ? 'All Categories' : cat.replace(/_/g, ' ')}
            </button>
          );
        })}
      </div>

      <div className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-2">
        {filtered.map((rule) => (
          <div
            key={rule.rule_id}
            className="flex flex-col justify-between rounded-2xl border border-[#E4E4E7] bg-[#FAFAFA] p-4 transition-colors hover:border-[#D4D4D8] hover:bg-white"
          >
            <div>
              <div className="flex items-start justify-between gap-2">
                <div>
                  <div className="text-sm font-semibold text-[#09090B]">{rule.name}</div>
                  <div className="mt-0.5 flex items-center gap-2 font-mono text-[11px] text-[#71717B]">
                    <span>{rule.provider}</span>
                    <span aria-hidden="true">·</span>
                    <span title="Minimum Shannon entropy (randomness score) required to trigger this rule">
                      min randomness {rule.min_entropy.toFixed(1)}
                    </span>
                  </div>
                </div>
                <SeverityBadge severity={rule.severity} />
              </div>

              <p className="mt-2.5 text-xs leading-relaxed text-[#52525C]">
                {rule.blast_radius}
              </p>
            </div>

            <div className="mt-3 flex items-center justify-between border-t border-[#E4E4E7]/80 pt-2.5 text-[11px]">
              <code className="font-mono text-[#71717B]">{rule.rule_id}</code>
              {rule.docs_url && (
                <a
                  href={rule.docs_url}
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex items-center gap-1 font-medium text-[#2559ED] hover:underline"
                >
                  Docs <ExternalLink className="h-3 w-3" aria-hidden="true" />
                </a>
              )}
            </div>
          </div>
        ))}
      </div>
    </section>
  );
}
