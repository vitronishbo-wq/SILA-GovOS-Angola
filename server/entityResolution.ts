/**
 * Pure deterministic Angolan alias normalization and reversible matching mirror (TD-08.L1).
 * Mirrors backend/app/entity_resolution/domain.py without external dependencies or ML.
 */

export interface NormalizedAlias {
  original: string;
  normalizedFull: string;
  canonicalKey: string;
  removedTokens: string[];
  appliedRules: string[];
}

export interface AliasMatchResult {
  aliasA: NormalizedAlias;
  aliasB: NormalizedAlias;
  status: 'MATCH_EXACT_CANONICAL' | 'MATCH_CANDIDATE_FUZZY' | 'NO_MATCH';
  similarityScore: number;
  jaroWinklerScore: number;
  tokenJaccardScore: number;
  reasons: string[];
}

const ACTIVE_ORTHO_MAP: Record<string, [string, string]> = {
  kwanza: ['cuanza', 'AO_ORTHO:kwanza->cuanza'],
  kwando: ['cuando', 'AO_ORTHO:kwando->cuando'],
  kuando: ['cuando', 'AO_ORTHO:kuando->cuando'],
  kubango: ['cubango', 'AO_ORTHO:kubango->cubango'],
  malange: ['malanje', 'AO_ORTHO:malange->malanje'],
};

const LEGAL_SUFFIXES: string[][] = [
  ['sociedade', 'unipessoal'],
  ['s', 'a', 'r', 'l'],
  ['s', 'a'],
  ['e', 'p'],
  ['e', 'i'],
  ['s', 'u'],
  ['limitada'],
  ['lda'],
  ['sa'],
  ['ep'],
  ['sarl'],
  ['ei'],
  ['su'],
];

const CONNECTORS = new Set(['de', 'da', 'do', 'dos', 'das', 'e']);

function round6(value: number): number {
  return Math.round(value * 1_000_000) / 1_000_000;
}

export function normalizeAngolanAlias(raw: string): NormalizedAlias {
  const rules: string[] = [];
  let removed: string[] = [];

  const stripped = raw.trim().replace(/\s+/g, ' ');
  const lowered = stripped.toLowerCase();
  const folded = lowered.normalize('NFD').replace(/[\u0300-\u036f]/g, '');
  if (folded !== lowered) {
    rules.push('DIACRITIC_FOLD');
  }

  const cleaned = folded.replace(/[^a-z0-9\s]+/g, ' ');
  const tokens = cleaned.split(/\s+/).filter(Boolean);
  if (cleaned.trim() !== folded) {
    rules.push('PUNCT_COLLAPSE');
  }
  const normalizedFull = tokens.join(' ');

  let working = [...tokens];
  while (working.length > 0) {
    let matched: string[] | null = null;
    for (const suffix of LEGAL_SUFFIXES) {
      if (working.length > suffix.length) {
        const tail = working.slice(working.length - suffix.length);
        if (suffix.every((part, idx) => tail[idx] === part)) {
          matched = suffix;
          break;
        }
      }
    }
    if (!matched) break;
    removed.push(...working.slice(working.length - matched.length));
    working = working.slice(0, working.length - matched.length);
    rules.push(`LEGAL_SUFFIX_STRIP:${matched.join('')}`);
  }

  const filtered: string[] = [];
  for (const tok of working) {
    if (CONNECTORS.has(tok)) {
      removed.push(tok);
      rules.push(`CONNECTOR_STRIP:${tok}`);
    } else {
      filtered.push(tok);
    }
  }
  if (filtered.length > 0) {
    working = filtered;
  } else {
    working = [...tokens];
    removed = [];
  }

  const canonicalTokens: string[] = [];
  for (const tok of working) {
    const replacement = ACTIVE_ORTHO_MAP[tok];
    if (replacement) {
      canonicalTokens.push(replacement[0]);
      if (!rules.includes(replacement[1])) {
        rules.push(replacement[1]);
      }
    } else {
      canonicalTokens.push(tok);
    }
  }

  return {
    original: raw,
    normalizedFull,
    canonicalKey: canonicalTokens.join(' '),
    removedTokens: removed,
    appliedRules: rules,
  };
}

function jaroWinkler(s1: string, s2: string): number {
  if (s1 === s2) return 1.0;
  const len1 = s1.length;
  const len2 = s2.length;
  if (len1 === 0 || len2 === 0) return 0.0;

  const matchDistance = Math.max(0, Math.floor(Math.max(len1, len2) / 2) - 1);
  const s1Matches = new Array<boolean>(len1).fill(false);
  const s2Matches = new Array<boolean>(len2).fill(false);
  let matches = 0;

  for (let i = 0; i < len1; i += 1) {
    const start = Math.max(0, i - matchDistance);
    const end = Math.min(i + matchDistance + 1, len2);
    for (let j = start; j < end; j += 1) {
      if (s2Matches[j] || s1[i] !== s2[j]) continue;
      s1Matches[i] = true;
      s2Matches[j] = true;
      matches += 1;
      break;
    }
  }
  if (matches === 0) return 0.0;

  let t = 0;
  let k = 0;
  for (let i = 0; i < len1; i += 1) {
    if (!s1Matches[i]) continue;
    while (!s2Matches[k]) k += 1;
    if (s1[i] !== s2[k]) t += 1;
    k += 1;
  }
  const jaro = (matches / len1 + matches / len2 + (matches - t / 2) / matches) / 3;
  let prefix = 0;
  const maxPrefix = Math.min(4, len1, len2);
  for (let i = 0; i < maxPrefix; i += 1) {
    if (s1[i] === s2[i]) prefix += 1;
    else break;
  }
  return round6(Math.min(1.0, jaro + prefix * 0.1 * (1.0 - jaro)));
}

function tokenJaccard(s1: string, s2: string): number {
  const t1 = new Set(s1.split(' ').filter(Boolean));
  const t2 = new Set(s2.split(' ').filter(Boolean));
  if (t1.size === 0 && t2.size === 0) return 1.0;
  if (t1.size === 0 || t2.size === 0) return 0.0;
  let intersection = 0;
  for (const tok of t1) {
    if (t2.has(tok)) intersection += 1;
  }
  const unionSize = t1.size + t2.size - intersection;
  return round6(intersection / unionSize);
}

function trigramJaccard(s1: string, s2: string): number {
  const grams = (value: string): Set<string> => {
    const padded = ` ${value} `;
    if (padded.length < 3) return new Set([padded]);
    const out = new Set<string>();
    for (let i = 0; i <= padded.length - 3; i += 1) {
      out.add(padded.slice(i, i + 3));
    }
    return out;
  };
  const g1 = grams(s1);
  const g2 = grams(s2);
  let intersection = 0;
  for (const g of g1) {
    if (g2.has(g)) intersection += 1;
  }
  return round6(intersection / (g1.size + g2.size - intersection));
}

export function compareAngolanAliases(
  rawA: string,
  rawB: string,
  minFuzzySimilarity = 0.85,
): AliasMatchResult {
  if (minFuzzySimilarity < 0.5 || minFuzzySimilarity > 1.0) {
    throw new Error('minFuzzySimilarity deve estar entre 0.5 e 1.0.');
  }
  const aliasA = normalizeAngolanAlias(rawA);
  const aliasB = normalizeAngolanAlias(rawB);
  const keyA = aliasA.canonicalKey;
  const keyB = aliasB.canonicalKey;

  if (!keyA || !keyB) {
    return {
      aliasA,
      aliasB,
      status: 'NO_MATCH',
      similarityScore: 0.0,
      jaroWinklerScore: 0.0,
      tokenJaccardScore: 0.0,
      reasons: ['EMPTY_CANONICAL_KEY'],
    };
  }

  if (keyA === keyB) {
    return {
      aliasA,
      aliasB,
      status: 'MATCH_EXACT_CANONICAL',
      similarityScore: 1.0,
      jaroWinklerScore: 1.0,
      tokenJaccardScore: 1.0,
      reasons: ['CANONICAL_KEY_EXACT'],
    };
  }

  const digitsA = (keyA.match(/\d+/g) ?? []).join('|');
  const digitsB = (keyB.match(/\d+/g) ?? []).join('|');
  if (digitsA !== digitsB) {
    return {
      aliasA,
      aliasB,
      status: 'NO_MATCH',
      similarityScore: 0.0,
      jaroWinklerScore: 0.0,
      tokenJaccardScore: 0.0,
      reasons: ['NUMERIC_TOKEN_CONFLICT'],
    };
  }

  if (keyA.length < 4 || keyB.length < 4) {
    return {
      aliasA,
      aliasB,
      status: 'NO_MATCH',
      similarityScore: 0.0,
      jaroWinklerScore: 0.0,
      tokenJaccardScore: 0.0,
      reasons: ['SHORT_TOKEN_EXACT_ONLY'],
    };
  }

  const jw = jaroWinkler(keyA, keyB);
  const jaccard = tokenJaccard(keyA, keyB);
  const trigram = trigramJaccard(keyA, keyB);
  const combined = round6(0.6 * jw + 0.4 * trigram);
  if (combined >= minFuzzySimilarity) {
    return {
      aliasA,
      aliasB,
      status: 'MATCH_CANDIDATE_FUZZY',
      similarityScore: combined,
      jaroWinklerScore: jw,
      tokenJaccardScore: jaccard,
      reasons: ['FUZZY_THRESHOLD_MET', 'REQUIRES_HUMAN_REVIEW'],
    };
  }

  return {
    aliasA,
    aliasB,
    status: 'NO_MATCH',
    similarityScore: combined,
    jaroWinklerScore: jw,
    tokenJaccardScore: jaccard,
    reasons: ['BELOW_SIMILARITY_THRESHOLD'],
  };
}
