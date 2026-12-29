import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import test from 'node:test';

function loadJson(relPath: string): Record<string, any> {
  return JSON.parse(readFileSync(resolve(process.cwd(), relPath), 'utf8'));
}

test('ontology.v1.json mantém paridade exacta com core.v1.json (TD-13)', () => {
  const core = loadJson('schemas/contracts/core.v1.json');
  const ontology = loadJson('schemas/contracts/ontology.v1.json');

  const coreMeta = core['x-sinse-meta'];
  const ontMeta = ontology['x-sinse-ontology-meta'];

  assert.equal(ontMeta.coreContractPath, 'schemas/contracts/core.v1.json');
  assert.equal(ontMeta.coreContractVersion, coreMeta.contractVersion);

  const coreEntityTypes = core.$defs.MetadataRecord.properties.entityType.enum;
  assert.deepEqual(ontMeta.entityTypes, coreEntityTypes);

  const requiredModules = ['search', 'dossiers', 'graph', 'geo', 'watchlists'];
  for (const mod of requiredModules) {
    assert.ok(ontMeta.allowedModules.includes(mod), `Módulo em falta em ontology.v1.json: ${mod}`);
  }

  assert.deepEqual(ontMeta.originModes, ['ORIGINAL', 'SYNTHETIC', 'SIMULATED']);
  assert.deepEqual(ontMeta.classificationLevels, [
    'PUBLICO',
    'RESERVADO',
    'SECRETO',
    'MUITO_SECRETO',
  ]);
});

test('ontology.v1.json bloqueia PII, campos extra e exige proveniência/classificação (TD-13)', () => {
  const core = loadJson('schemas/contracts/core.v1.json');
  const ontology = loadJson('schemas/contracts/ontology.v1.json');

  const deniedKeys = new Set<string>(
    core['x-sinse-meta'].piiDeniedKeys.map((k: string) => k.toLowerCase()),
  );

  for (const defName of ['OntologyProvenance', 'OntologyEntity', 'OntologyRelation']) {
    const def = ontology.$defs[defName];
    assert.ok(def, `Definição em falta: ${defName}`);
    assert.equal(def.additionalProperties, false, `${defName} deve ter additionalProperties: false`);

    const propKeys = Object.keys(def.properties ?? {});
    for (const key of propKeys) {
      assert.equal(
        deniedKeys.has(key.toLowerCase()),
        false,
        `${defName} não pode expor chave PII proibida: ${key}`,
      );
    }
  }

  for (const field of ['entityType', 'classification', 'validityState', 'validFrom', 'provenance']) {
    assert.ok(
      ontology.$defs.OntologyEntity.required.includes(field),
      `OntologyEntity deve exigir '${field}'.`,
    );
  }
  for (const field of [
    'relationType',
    'sourceEntityId',
    'targetEntityId',
    'classification',
    'validityState',
    'validFrom',
    'provenance',
  ]) {
    assert.ok(
      ontology.$defs.OntologyRelation.required.includes(field),
      `OntologyRelation deve exigir '${field}'.`,
    );
  }
});
