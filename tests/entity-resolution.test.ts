import assert from 'node:assert/strict';
import test from 'node:test';
import { compareAngolanAliases, normalizeAngolanAlias } from '../server/entityResolution.ts';

test('Angolan orthographic and legal suffix normalization preserves reversibility', () => {
  const a = normalizeAngolanAlias('Kwanza-Norte Logística, Lda.');
  const b = normalizeAngolanAlias('Cuanza Norte Logistica Limitada');
  assert.equal(a.canonicalKey, 'cuanza norte logistica');
  assert.equal(b.canonicalKey, 'cuanza norte logistica');
  assert.equal(a.original, 'Kwanza-Norte Logística, Lda.');
  assert.ok(a.appliedRules.includes('AO_ORTHO:kwanza->cuanza'));
  assert.ok(a.appliedRules.includes('LEGAL_SUFFIX_STRIP:lda'));

  const res = compareAngolanAliases('Kuando Kubango', 'Cuando Cubango');
  assert.equal(res.status, 'MATCH_EXACT_CANONICAL');
  assert.equal(res.similarityScore, 1.0);
});

test('Fuzzy matching guards prevent short-token and numeric false positives', () => {
  const shortRes = compareAngolanAliases('BFA', 'BPC');
  assert.equal(shortRes.status, 'NO_MATCH');
  assert.ok(shortRes.reasons.includes('SHORT_TOKEN_EXACT_ONLY'));

  const numRes = compareAngolanAliases('Contrato Porto Luanda 102', 'Contrato Porto Luanda 103');
  assert.equal(numRes.status, 'NO_MATCH');
  assert.ok(numRes.reasons.includes('NUMERIC_TOKEN_CONFLICT'));

  const fuzzyRes = compareAngolanAliases('Sonangol Distribuidora', 'Sonangol Distribidora');
  assert.equal(fuzzyRes.status, 'MATCH_CANDIDATE_FUZZY');
  assert.ok(fuzzyRes.reasons.includes('REQUIRES_HUMAN_REVIEW'));
});
