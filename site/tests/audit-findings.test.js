const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const root = path.resolve(__dirname, "../..");
const read = (relativePath) => fs.readFileSync(path.join(root, relativePath), "utf8");

test("hallazgo 4: README ofrece instalación rápida del paquete publicado", () => {
  for (const [file, heading] of [["README.md", "Quick start"], ["README.es.md", "Primer minuto"]]) {
    const readme = read(file);
    assert.ok(readme.includes("## " + heading));
    assert.ok(readme.includes("VorCommanderPilot-0.1.0-beta.5-win-x64.zip"));
    assert.ok(readme.includes("releases/tag/v0.1.0-beta.5"));
    assert.match(readme, /docs\/PILOT_INSTALLER_README\.md/);
    assert.match(readme, /Windows 10\/11/);
  }
});

test("hallazgo 7: las portadas enlazan el ZIP publicado sin mensajes obsoletos", () => {
  const version = "0.1.0-beta.5";
  const zip = "VorCommanderPilot-" + version + "-win-x64.zip";
  const releases = "https://github.com/BrierAinz/vor-commander/releases";
  const download = releases + "/download/v" + version + "/" + zip;
  const sha256 = "f764447e920399d765c2b50889a531dd8dda119b6fffbcc1bbb94a4a26841ad4";
  for (const page of ["site/index.html", "site/en/index.html"]) {
    const html = read(page);
    assert.doesNotMatch(html, /ZIP (?:de la primera versión llega pronto|release is coming soon)|vor-pilot\.zip/);
    const links = [...html.matchAll(/href="([^"]+\/releases\/[^"]+)"/g)].map(m => m[1]);
    assert.deepEqual(links.sort(), [download, download, download + ".sha256", releases + "/tag/v" + version].sort(), page);
    assert.deepEqual(html.match(/[a-f0-9]{64}/g), [sha256], page);
    assert.ok(html.includes("Get-FileHash -Algorithm SHA256 .\\" + zip), page);
    assert.ok(html.includes(">v" + version + "</a>"), page);
    assert.doesNotMatch(html, /0\.1\.0-beta\.[1-4]\b/);
  }
});

test("hallazgo 8: las rutas y fragmentos ingleses están localizados", () => {
  const english = read("site/en/index.html");
  for (const fragment of ["how-it-works", "security", "comparison", "installation", "waitlist"]) {
    assert.match(english, new RegExp(`id="${fragment}"`));
    assert.match(english, new RegExp(`href="#${fragment}"`));
  }
  assert.doesNotMatch(english, /#(?:como-funciona|seguridad|comparativa|instalacion|lista-espera)/);
  assert.ok(fs.existsSync(path.join(root, "site/en/waitlist.html")));
  assert.ok(!fs.existsSync(path.join(root, "site/en/lista-espera.html")));
  assert.match(read("site/functions/api/waitlist.js"), /resultPath: "\/en\/waitlist"/);
});

test("hallazgo 9: los errores del formulario anuncian campo y estado", () => {
  for (const page of ["site/index.html", "site/en/index.html"]) {
    const html = read(page);
    assert.match(html, /id="wl-email"[^>]*aria-describedby="waitlist-status"/);
    assert.match(html, /id="waitlist-status"[^>]*tabindex="-1"/);
  }
  const script = read("site/assets/waitlist.js");
  assert.match(script, /email\.setAttribute\("aria-invalid", "true"\)/);
  assert.match(script, /status\.focus\(\)/);
});

test("hallazgo 10: el conmutador usa nombre estable con aria-pressed", () => {
  const labels = { "site/index.html": "Tema visual", "site/en/index.html": "Visual theme" };
  for (const [page, label] of Object.entries(labels)) {
    const html = read(page);
    assert.match(html, new RegExp(`id="theme-toggle"[^>]*aria-label="${label}"[^>]*aria-pressed="false"`));
    assert.doesNotMatch(html, /data-label-to-(?:light|dark)/);
  }
  assert.doesNotMatch(read("site/assets/main.js"), /setAttribute\("aria-label"/);
});

test("hallazgo 13: la comparativa destaca integridad y no el recuento de prompts", () => {
  for (const page of ["site/index.html", "site/en/index.html"]) {
    const html = read(page);
    assert.doesNotMatch(html, /(?:Prompts incluidos|Included prompts|42, (?:en español|in Spanish))/);
    assert.match(html, /(?:Integridad de la auditoría|Audit integrity)/);
    assert.match(html, /(?:Cadena de hashes|Hash chain)/);
  }
});

test("hallazgo 14: el destino del enlace de salto puede recibir foco", () => {
  for (const page of ["site/index.html", "site/en/index.html"]) {
    assert.match(read(page), /<main id="main" tabindex="-1">/);
  }
});

test("hallazgo 15: Turnstile bloqueado termina con ayuda y contacto directo", () => {
  const script = read("site/assets/waitlist.js");
  assert.match(script, /setTimeout\([^]*TURNSTILE_LOAD_TIMEOUT_MS/);
  assert.match(script, /window\.turnstile/);
  assert.match(script, /mailto:contact@brierstudios\.com/);
  for (const page of ["site/index.html", "site/en/index.html"]) {
    assert.match(read(page), /data-msg-turnstile-unavailable=/);
  }
});
