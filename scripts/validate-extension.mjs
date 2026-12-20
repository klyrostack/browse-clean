import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const failures = [];

function check(condition, message) {
  if (!condition) {
    failures.push(message);
  }
}

function readJson(relPath) {
  const fullPath = path.join(ROOT, relPath);
  const raw = fs.readFileSync(fullPath, 'utf8');
  return JSON.parse(raw);
}

// 1. Validate manifest.json structure and referenced assets
const manifest = readJson('manifest.json');
check(manifest.manifest_version === 3, 'manifest_version must be 3');
check(typeof manifest.name === 'string' && manifest.name.length > 0, 'manifest.name must be non-empty');
check(typeof manifest.version === 'string' && /^\d+\.\d+\.\d+/.test(manifest.version), 'manifest.version must follow semver');
check(
  typeof manifest.minimum_chrome_version === 'string' && parseInt(manifest.minimum_chrome_version, 10) >= 109,
  'manifest.minimum_chrome_version must be declared and >= 109'
);
check(
  manifest.background && manifest.background.service_worker,
  'manifest.background.service_worker must be declared'
);
check(
  manifest.storage && manifest.storage.managed_schema,
  'manifest.storage.managed_schema must be declared'
);
check(
  manifest.content_security_policy &&
    typeof manifest.content_security_policy.extension_pages === 'string' &&
    manifest.content_security_policy.extension_pages.includes("object-src 'none'"),
  'manifest.content_security_policy.extension_pages must disallow object-src'
);

const referencedFiles = new Set();
if (manifest.background?.service_worker) referencedFiles.add(manifest.background.service_worker);
if (manifest.action?.default_popup) referencedFiles.add(manifest.action.default_popup);
if (manifest.options_ui?.page) referencedFiles.add(manifest.options_ui.page);
if (manifest.storage?.managed_schema) referencedFiles.add(manifest.storage.managed_schema);
for (const iconPath of Object.values(manifest.icons || {})) referencedFiles.add(iconPath);
for (const iconPath of Object.values(manifest.action?.default_icon || {})) referencedFiles.add(iconPath);
for (const cs of manifest.content_scripts || []) {
  for (const jsFile of cs.js || []) referencedFiles.add(jsFile);
  for (const cssFile of cs.css || []) referencedFiles.add(cssFile);
}

for (const relPath of referencedFiles) {
  check(fs.existsSync(path.join(ROOT, relPath)), `Manifest references missing file: ${relPath}`);
}

const mainWorldScript = (manifest.content_scripts || []).find(
  (cs) => Array.isArray(cs.js) && cs.js.includes('main_world.js')
);
check(Boolean(mainWorldScript), 'manifest.json must register main_world.js in content_scripts');
if (mainWorldScript) {
  check(mainWorldScript.world === 'MAIN', 'main_world.js must run with world: "MAIN"');
  check(mainWorldScript.run_at === 'document_start', 'main_world.js must run at document_start');
}

// 1b. Validate i18n locale catalog when _locales/ or default_locale is configured
const localesDir = path.join(ROOT, '_locales');
if (fs.existsSync(localesDir) || manifest.default_locale) {
  check(typeof manifest.default_locale === 'string' && manifest.default_locale.length > 0, 'manifest.default_locale must be set when _locales/ is present');
  if (manifest.default_locale) {
    const messagesRel = `_locales/${manifest.default_locale}/messages.json`;
    const messagesPath = path.join(ROOT, messagesRel);
    check(fs.existsSync(messagesPath), `Missing default_locale catalog: ${messagesRel}`);
    if (fs.existsSync(messagesPath)) {
      const catalog = readJson(messagesRel);
      const msgMatches = JSON.stringify(manifest).matchAll(/__MSG_([A-Za-z0-9_]+)__/g);
      for (const m of msgMatches) {
        const key = m[1];
        check(catalog[key] && typeof catalog[key].message === 'string' && catalog[key].message.length > 0, `Missing _locales key "${key}" referenced in manifest.json`);
      }
    }
  }
}

// 1c. Verify enterprise procurement & compliance documentation files
for (const docFile of ['PRIVACY.md', 'PERMISSIONS.md', 'SECURITY.md', 'EULA.md']) {
  check(fs.existsSync(path.join(ROOT, docFile)), `Missing enterprise compliance document: ${docFile}`);
}

// 2. Sync package.json version with manifest.json
const pkg = readJson('package.json');
check(pkg.version === manifest.version, `package.json version (${pkg.version}) must match manifest.json (${manifest.version})`);

// 3. Validate managed_schema.json & cross-check DEFAULT_SETTINGS in background.js
const schema = readJson(manifest.storage.managed_schema);
check(schema.type === 'object' && schema.properties && typeof schema.properties === 'object', 'managed_schema.json must be an object schema');
const allowedSchemaTypes = new Set(['boolean', 'string', 'integer', 'number', 'array', 'object']);
for (const [key, prop] of Object.entries(schema.properties || {})) {
  check(allowedSchemaTypes.has(prop.type), `managed_schema property "${key}" has invalid type "${prop.type}"`);
  if (prop.type === 'array') {
    check(prop.items && allowedSchemaTypes.has(prop.items.type), `managed_schema array property "${key}" missing valid items.type`);
  }
}

const backgroundSrc = fs.readFileSync(path.join(ROOT, 'background.js'), 'utf8');
const defaultSettingsMatch = backgroundSrc.match(/const DEFAULT_SETTINGS = \{([\s\S]*?)\n\};/);
check(Boolean(defaultSettingsMatch), 'Could not locate DEFAULT_SETTINGS in background.js');
if (defaultSettingsMatch) {
  const defaultKeys = new Set(
    [...defaultSettingsMatch[1].matchAll(/^\s*([a-zA-Z0-9_]+):/gm)].map((m) => m[1])
  );
  for (const key of Object.keys(schema.properties || {})) {
    if (key === 'forcedLockedSettings') continue;
    check(defaultKeys.has(key), `managed_schema key "${key}" missing from DEFAULT_SETTINGS in background.js`);
  }
}

// 4. Security & static hygiene invariants
const optionsSrc = fs.readFileSync(path.join(ROOT, 'options.js'), 'utf8');
const engineSrc = fs.readFileSync(path.join(ROOT, 'engine.js'), 'utf8');

check(!/\.innerHTML\b/.test(optionsSrc), 'options.js must not use .innerHTML sinks');
check(!/\.innerHTML\b/.test(engineSrc), 'engine.js must not use .innerHTML sinks');
check(!/\b(?:window\.)?prompt\s*\(/.test(optionsSrc), 'options.js must not call window.prompt()');
check(!/createElement\s*\(\s*['"]script['"]\s*\)/.test(engineSrc), 'engine.js must not inject inline <script> tags');
check(!/storage\.local\.set\s*\(\s*\{[^}]*privateKeyJwk/.test(backgroundSrc), 'background.js must never write privateKeyJwk to chrome.storage.local');

const fleetAppPath = path.join(ROOT, 'fleet-console/public/app.js');
if (fs.existsSync(fleetAppPath)) {
  const fleetAppSrc = fs.readFileSync(fleetAppPath, 'utf8');
  check(!/\.innerHTML\b/.test(fleetAppSrc), 'fleet-console/public/app.js must not use .innerHTML sinks');
  check(!/\b(?:window\.)?prompt\s*\(/.test(fleetAppSrc), 'fleet-console/public/app.js must not call prompt()');
}

// 5. HTML DOM element ID consistency check
for (const [htmlFile, jsFile] of [
  ['options.html', 'options.js'],
  ['popup.html', 'popup.js'],
  ['fleet-console/public/index.html', 'fleet-console/public/app.js']
]) {
  const html = fs.readFileSync(path.join(ROOT, htmlFile), 'utf8');
  const js = fs.readFileSync(path.join(ROOT, jsFile), 'utf8');
  const re = /document\.getElementById\(\s*['"]([A-Za-z0-9_-]+)['"]\s*\)/g;
  let m;
  while ((m = re.exec(js)) !== null) {
    const id = m[1];
    const hasId = html.includes(`id="${id}"`) || html.includes(`id='${id}'`);
    check(hasId, `${jsFile} references #${id} which is missing from ${htmlFile}`);
  }
}

// 6. Syntax check across all runtime & tooling JS files
const jsFilesToCheck = [
  'background.js',
  'engine.js',
  'main_world.js',
  'options.js',
  'popup.js',
  'eslint.config.mjs',
  'playwright.config.mjs',
  'scripts/validate-extension.mjs',
  'scripts/package-release.mjs',
  'scripts/package-enterprise.mjs',
  'fleet-console/server.mjs',
  'fleet-console/public/app.js'
];
for (const rel of jsFilesToCheck) {
  const fullPath = path.join(ROOT, rel);
  if (!fs.existsSync(fullPath)) continue;
  try {
    execFileSync(process.execPath, ['--check', fullPath], { stdio: 'pipe' });
  } catch (err) {
    failures.push(`Syntax check failed in ${rel}: ${err.stderr?.toString() || err.message}`);
  }
}

if (failures.length > 0) {
  console.error('Extension validation failed:\n' + failures.map((f) => `  - ${f}`).join('\n'));
  process.exit(1);
}

console.log(`Validated manifest v${manifest.version}, ${Object.keys(schema.properties || {}).length} schema keys, DOM IDs, security invariants, and JS syntax.`);
