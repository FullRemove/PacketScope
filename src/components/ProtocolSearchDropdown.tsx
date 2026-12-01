import React, { useEffect, useMemo, useRef, useState } from 'react';
import { Check, ChevronDown, Search, X } from 'lucide-react';
import { useI18n } from '../i18n/I18nContext';
import {
  buildProtocolDropdownOptions,
  COMMON_NETWORK_PROTOCOLS,
} from '../intelligence/protocolFilter';
import type { ProtocolRecentEventItem, ProtocolSummaryItem } from '../types/packetscope';

interface ProtocolSearchDropdownProps {
  summary: ProtocolSummaryItem[];
  recent: ProtocolRecentEventItem[];
  selectedProtocol: string;
  onSelectProtocol: (protocol: string) => void;
}

export function ProtocolSearchDropdown({
  summary,
  recent,
  selectedProtocol,
  onSelectProtocol,
}: ProtocolSearchDropdownProps) {
  const { t } = useI18n();
  const [isOpen, setIsOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [highlightedIndex, setHighlightedIndex] = useState(0);

  const containerRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const searchInputRef = useRef<HTMLInputElement>(null);

  const options = useMemo(
    () => buildProtocolDropdownOptions(summary, recent, searchQuery),
    [summary, recent, searchQuery]
  );

  const allOptions = useMemo(
    () => buildProtocolDropdownOptions(summary, recent, ''),
    [summary, recent]
  );

  const commonOptions = useMemo(
    () => options.filter((o) => o.category === 'common'),
    [options]
  );

  const observedOptions = useMemo(
    () => options.filter((o) => o.category === 'observed'),
    [options]
  );

  const selectedOptionMeta = useMemo(() => {
    if (!selectedProtocol) return null;
    return (
      allOptions.find(
        (o) => o.protocol.toUpperCase() === selectedProtocol.trim().toUpperCase()
      ) || null
    );
  }, [allOptions, selectedProtocol]);

  useEffect(() => {
    if (!isOpen) return;
    setHighlightedIndex(0);
    const frame = window.requestAnimationFrame(() => {
      searchInputRef.current?.focus();
    });
    return () => window.cancelAnimationFrame(frame);
  }, [isOpen]);

  useEffect(() => {
    setHighlightedIndex(0);
  }, [searchQuery]);

  useEffect(() => {
    if (!isOpen) return;
    const handlePointerDown = (event: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(event.target as Node)) {
        setIsOpen(false);
      }
    };
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setIsOpen(false);
        triggerRef.current?.focus();
      }
    };
    document.addEventListener('mousedown', handlePointerDown);
    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('mousedown', handlePointerDown);
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [isOpen]);

  const handleToggleProtocol = (proto: string) => {
    if (selectedProtocol.toUpperCase() === proto.toUpperCase()) {
      onSelectProtocol('');
    } else {
      onSelectProtocol(proto);
    }
    setIsOpen(false);
    setSearchQuery('');
  };

  const handleSearchKeyDown = (event: React.KeyboardEvent<HTMLInputElement>) => {
    if (options.length === 0) return;
    if (event.key === 'ArrowDown') {
      event.preventDefault();
      setHighlightedIndex((prev) => (prev + 1) % options.length);
    } else if (event.key === 'ArrowUp') {
      event.preventDefault();
      setHighlightedIndex((prev) => (prev - 1 + options.length) % options.length);
    } else if (event.key === 'Enter') {
      event.preventDefault();
      const target = options[highlightedIndex];
      if (target) {
        handleToggleProtocol(target.protocol);
      }
    }
  };

  const orderedVisibleOptions = useMemo(
    () => [...commonOptions, ...observedOptions],
    [commonOptions, observedOptions]
  );

  return (
    <div className="flex flex-wrap items-center gap-2" ref={containerRef}>
      {/* Quick-toggle segmented controls for common network protocols */}
      <div
        className="ps-segmented"
        role="group"
        aria-label={t('protoDropdownLabel')}
      >
        <button
          type="button"
          onClick={() => onSelectProtocol('')}
          data-testid="proto-quick-all"
          className={`ps-segmented-btn ${
            !selectedProtocol ? 'ps-segmented-btn-active' : ''
          }`}
        >
          {t('protoQuickAll')}
        </button>
        {COMMON_NETWORK_PROTOCOLS.map((proto) => {
          const isActive = selectedProtocol.toUpperCase() === proto;
          return (
            <button
              key={proto}
              type="button"
              onClick={() => handleToggleProtocol(proto)}
              data-testid={`proto-quick-${proto.toLowerCase()}`}
              aria-pressed={isActive}
              className={`ps-segmented-btn font-mono ${
                isActive ? 'ps-segmented-btn-active' : ''
              }`}
            >
              {proto}
            </button>
          );
        })}
      </div>

      {/* Searchable Protocol Dropdown */}
      <div className="relative">
        <div className="flex items-center gap-1">
          <button
            ref={triggerRef}
            type="button"
            onClick={() => setIsOpen((prev) => !prev)}
            aria-haspopup="listbox"
            aria-expanded={isOpen}
            aria-label={t('protoDropdownLabel')}
            data-testid="protocol-search-dropdown-trigger"
            className={`inline-flex items-center justify-between gap-2.5 min-w-[205px] min-h-[2.25rem] px-3 py-1.5 text-xs font-medium rounded-lg border transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/60 cursor-pointer ${
              selectedProtocol
                ? 'bg-[var(--ps-accent-soft)] border-[var(--ps-border-accent)] text-blue-200'
                : 'bg-[var(--ps-bg-canvas)] border-[var(--ps-border-subtle)] text-slate-200 hover:border-[var(--ps-border-strong)]'
            }`}
          >
            <span className="inline-flex items-center gap-2 truncate">
              <Search className="w-3.5 h-3.5 text-slate-400 shrink-0" />
              <span className={selectedProtocol ? 'font-mono font-semibold text-white' : ''}>
                {selectedProtocol || t('protoDropdownTriggerAll')}
              </span>
              {selectedOptionMeta && (
                <span className="font-mono tabular-nums text-[11px] text-blue-300/90" dir="ltr">
                  ({selectedOptionMeta.observationCount})
                </span>
              )}
            </span>
            <ChevronDown
              className={`w-3.5 h-3.5 text-slate-400 shrink-0 transition-transform duration-150 ${
                isOpen ? 'rotate-180' : ''
              }`}
            />
          </button>

          {selectedProtocol && (
            <button
              type="button"
              onClick={() => {
                onSelectProtocol('');
                setSearchQuery('');
              }}
              aria-label={t('protoDropdownClear')}
              title={t('protoDropdownClear')}
              data-testid="protocol-filter-clear-btn"
              className="ps-btn-icon"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          )}
        </div>

        {isOpen && (
          <div
            className="absolute start-0 mt-2 w-80 max-w-[calc(100vw-2rem)] rounded-xl bg-[#090e19]/98 backdrop-blur-md border border-[var(--ps-border-strong)] shadow-2xl z-40 overflow-hidden"
            data-testid="protocol-search-dropdown-panel"
          >
            {/* Search Input */}
            <div className="p-2.5 border-b border-slate-800/80">
              <div className="relative flex items-center">
                <Search className="w-3.5 h-3.5 text-slate-400 absolute start-2.5 pointer-events-none" />
                <input
                  ref={searchInputRef}
                  type="text"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  onKeyDown={handleSearchKeyDown}
                  placeholder={t('protoDropdownSearchPlaceholder')}
                  aria-label={t('protoDropdownSearchPlaceholder')}
                  data-testid="protocol-search-dropdown-input"
                  className="ps-input w-full ps-8 pe-7 py-1.5"
                />
                {searchQuery && (
                  <button
                    type="button"
                    onClick={() => setSearchQuery('')}
                    aria-label={t('protoDropdownClear')}
                    className="absolute end-2 text-slate-400 hover:text-white"
                  >
                    <X className="w-3 h-3" />
                  </button>
                )}
              </div>
            </div>

            {/* Option List */}
            <div
              role="listbox"
              aria-label={t('protoDropdownLabel')}
              className="max-h-72 overflow-y-auto py-1.5"
            >
              {orderedVisibleOptions.length === 0 ? (
                <div className="px-3 py-5 text-center text-xs text-slate-400">
                  {t('protoDropdownNoMatches', { query: searchQuery.trim() })}
                </div>
              ) : (
                <>
                  {commonOptions.length > 0 && (
                    <div>
                      <div className="px-3 py-1 text-[11px] font-medium text-slate-400">
                        {t('protoDropdownCommonGroup')}
                      </div>
                      {commonOptions.map((opt) => {
                        const globalIdx = orderedVisibleOptions.findIndex(
                          (item) => item.protocol === opt.protocol
                        );
                        const isSelected =
                          selectedProtocol.toUpperCase() === opt.protocol.toUpperCase();
                        const isHighlighted = globalIdx === highlightedIndex;
                        return (
                          <button
                            key={`common-${opt.protocol}`}
                            type="button"
                            role="option"
                            aria-selected={isSelected}
                            data-testid={`protocol-option-${opt.protocol.toLowerCase()}`}
                            onMouseEnter={() => setHighlightedIndex(globalIdx)}
                            onClick={() => handleToggleProtocol(opt.protocol)}
                            className={`w-full px-3 py-2 text-start flex items-center justify-between gap-2 text-xs transition-colors ${
                              isSelected
                                ? 'bg-blue-600/20 text-blue-200'
                                : isHighlighted
                                ? 'bg-slate-800/70 text-white'
                                : 'text-slate-200 hover:bg-slate-800/50'
                            }`}
                          >
                            <div className="min-w-0 flex-1">
                              <div className="flex items-center gap-2">
                                <span className="font-mono font-semibold text-white" dir="ltr">
                                  {opt.label}
                                </span>
                                {isSelected && (
                                  <Check className="w-3.5 h-3.5 text-blue-400 shrink-0" />
                                )}
                              </div>
                              <p className="text-[11px] text-slate-400 truncate mt-0.5">
                                {opt.description}
                              </p>
                            </div>
                            <span
                              className="font-mono tabular-nums text-[11px] text-slate-400 shrink-0"
                              dir="ltr"
                            >
                              {opt.observationCount.toLocaleString()}
                            </span>
                          </button>
                        );
                      })}
                    </div>
                  )}

                  {observedOptions.length > 0 && (
                    <div className={commonOptions.length > 0 ? 'mt-1 pt-1 border-t border-slate-800/70' : ''}>
                      <div className="px-3 py-1 text-[11px] font-medium text-slate-400">
                        {t('protoDropdownObservedGroup')}
                      </div>
                      {observedOptions.map((opt) => {
                        const globalIdx = orderedVisibleOptions.findIndex(
                          (item) => item.protocol === opt.protocol
                        );
                        const isSelected =
                          selectedProtocol.toUpperCase() === opt.protocol.toUpperCase();
                        const isHighlighted = globalIdx === highlightedIndex;
                        return (
                          <button
                            key={`obs-${opt.protocol}`}
                            type="button"
                            role="option"
                            aria-selected={isSelected}
                            data-testid={`protocol-option-${opt.protocol.toLowerCase().replace(/[^a-z0-9]/g, '-')}`}
                            onMouseEnter={() => setHighlightedIndex(globalIdx)}
                            onClick={() => handleToggleProtocol(opt.protocol)}
                            className={`w-full px-3 py-2 text-start flex items-center justify-between gap-2 text-xs transition-colors ${
                              isSelected
                                ? 'bg-blue-600/20 text-blue-200'
                                : isHighlighted
                                ? 'bg-slate-800/70 text-white'
                                : 'text-slate-200 hover:bg-slate-800/50'
                            }`}
                          >
                            <div className="min-w-0 flex-1">
                              <div className="flex items-center gap-2">
                                <span className="font-mono font-semibold text-blue-300" dir="ltr">
                                  {opt.label}
                                </span>
                                {isSelected && (
                                  <Check className="w-3.5 h-3.5 text-blue-400 shrink-0" />
                                )}
                              </div>
                              <p className="text-[11px] text-slate-400 truncate mt-0.5">
                                {opt.description}
                              </p>
                            </div>
                            <span
                              className="font-mono tabular-nums text-[11px] text-slate-400 shrink-0"
                              dir="ltr"
                            >
                              {opt.observationCount.toLocaleString()}
                            </span>
                          </button>
                        );
                      })}
                    </div>
                  )}
                </>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
