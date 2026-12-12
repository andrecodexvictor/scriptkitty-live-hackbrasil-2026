import { readFileSync } from 'node:fs';

const catalog = JSON.parse(readFileSync(new URL('./coverage.json', import.meta.url), 'utf8'));
const selectors = process.argv.slice(2);

if (selectors.length === 0 || selectors.includes('--help')) {
  console.log('Uso: node skills/plan.mjs --list | --all | <ID, nome da skill ou categoria> [...]');
  process.exit(0);
}

const known = new Set(catalog.flatMap(({ id, category, skill }) => [id, category, skill]));
const invalid = selectors.filter((selector) => !known.has(selector) && !['--list', '--all'].includes(selector));
if (invalid.length > 0) {
  console.error(`Domínio ou categoria desconhecida: ${invalid.join(', ')}. Consulte --list.`);
  process.exit(2);
}

const showAll = selectors.includes('--all') || selectors.includes('--list');
const selected = catalog.filter(({ id, category, skill }) =>
  showAll || [id, category, skill].some(value => selectors.includes(value)));
console.log('ScriptKitty · Plano de revisão defensiva');
for (const entry of selected) {
  console.log(`${entry.category}  ${entry.id}  skills/${entry.skill}/SKILL.md`);
}
console.log(`${selected.length} entradas selecionadas. Registre escopo, evidência e pendências por entrada.`);
