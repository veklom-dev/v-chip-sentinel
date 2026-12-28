import React, { createContext, useContext, useState } from 'react';
import enCA from '../locales/en-CA.json';
import frCA from '../locales/fr-CA.json';

export type LocaleCode = 'en-CA' | 'fr-CA';
export type TranslationKey = keyof typeof enCA;

const DICTIONARIES: Record<LocaleCode, Record<TranslationKey, string>> = {
  'en-CA': enCA,
  'fr-CA': frCA,
};

interface I18nContextValue {
  locale: LocaleCode;
  setLocale: (loc: LocaleCode) => void;
  t: (key: TranslationKey) => string;
}

const I18nContext = createContext<I18nContextValue>({
  locale: 'en-CA',
  setLocale: () => {},
  t: (key) => enCA[key],
});

export const I18nProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [locale, setLocaleState] = useState<LocaleCode>(() => {
    if (typeof window !== 'undefined') {
      const saved = window.localStorage.getItem('sentinel_locale');
      if (saved === 'fr-CA' || saved === 'en-CA') return saved;
      if (window.navigator.language.toLowerCase().startsWith('fr')) return 'fr-CA';
    }
    return 'en-CA';
  });

  const setLocale = (loc: LocaleCode) => {
    setLocaleState(loc);
    if (typeof window !== 'undefined') {
      window.localStorage.setItem('sentinel_locale', loc);
    }
  };

  const t = (key: TranslationKey): string => DICTIONARIES[locale][key] ?? enCA[key];

  return (
    <I18nContext.Provider value={{ locale, setLocale, t }}>
      {children}
    </I18nContext.Provider>
  );
};

export function useI18n(): I18nContextValue {
  return useContext(I18nContext);
}
