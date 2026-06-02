const http = require('http');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const crypto = require('crypto');
const { execFile } = require('child_process');

const root = __dirname;
const port = Number(process.env.PORT || 3000);
const maxApkBytes = Number(process.env.MAX_APK_MB || 300) * 1024 * 1024;

loadEnv(path.join(root, '.env'));

const systemPrompt = 'You are an elite Android security researcher and APK reverse engineer. Return ONLY valid JSON, no markdown fences, no preamble, no explanation outside the JSON.';

const providers = [
  {
    name: 'Groq',
    key: process.env.GROQ_API_KEY,
    url: 'https://api.groq.com/openai/v1/chat/completions',
    models: ['llama-3.3-70b-versatile', 'llama-3.1-8b-instant', 'gemma2-9b-it']
  },
  {
    name: 'Cerebras',
    key: process.env.CEREBRAS_API_KEY,
    url: 'https://api.cerebras.ai/v1/chat/completions',
    models: ['gpt-oss-120b', 'llama-4-scout-17b-16e-instruct', 'llama-3.3-70b', 'llama3.1-8b']
  },
  {
    name: 'Mistral',
    key: process.env.MISTRAL_API_KEY,
    url: 'https://api.mistral.ai/v1/chat/completions',
    models: ['mistral-large-2512', 'mistral-medium-latest', 'mistral-small-latest', 'codestral-latest']
  },
  {
    name: 'OpenRouter',
    key: process.env.OPENROUTER_API_KEY,
    url: 'https://openrouter.ai/api/v1/chat/completions',
    models: [
      'openai/gpt-oss-120b:free',
      'meta-llama/llama-3.3-70b-instruct:free',
      'qwen/qwen3-coder:free',
      'google/gemma-4-26b-a4b-it:free'
    ],
    headers: {
      'HTTP-Referer': 'http://localhost:' + port,
      'X-Title': 'APK Analyzer'
    }
  }
];

const server = http.createServer(async (req, res) => {
  try {
    setCorsHeaders(res);
    if (req.method === 'OPTIONS') {
      res.writeHead(204);
      return res.end();
    }

    const url = new URL(req.url, 'http://localhost');

    if (req.method === 'POST' && url.pathname === '/api/analyze') {
      const body = await readJson(req);
      if (!body.prompt || typeof body.prompt !== 'string') {
        return sendJson(res, 400, { error: 'Missing prompt' });
      }

      const result = await callWithFailover(body.prompt);
      return sendJson(res, 200, result);
    }

    if (req.method === 'POST' && url.pathname === '/api/scan-apk') {
      const fileName = decodeURIComponent(req.headers['x-file-name'] || 'app.apk');
      const buffer = await readBinary(req, maxApkBytes);
      const result = scanApk(buffer, fileName);
      return sendJson(res, 200, result);
    }

    if (req.method === 'GET' && url.pathname === '/api/tools') {
      const result = await detectLocalTools();
      return sendJson(res, 200, result);
    }

    if (req.method === 'GET' && url.pathname === '/api/health') {
      return sendJson(res, 200, {
        ok: true,
        service: 'apk-analyzer',
        version: '2.1.0',
        static: {
          indexExists: fs.existsSync(path.join(root, 'index.html')),
          rootFiles: safeRootFiles()
        },
        checkedAt: new Date().toISOString()
      });
    }

    if (req.method === 'GET') {
      const filePath = resolveStaticPath(url.pathname);
      if (!filePath) return sendText(res, 403, 'Forbidden');
      return serveFile(res, filePath);
    }

    sendText(res, 405, 'Method not allowed');
  } catch (err) {
    sendJson(res, 500, { error: cleanError(err) });
  }
});

server.listen(port, () => {
  console.log('APK Analyzer running at http://localhost:' + port);
  console.log('AI failover order: ' + configuredProviders().map(p => p.name).join(' -> '));
});

function loadEnv(envPath) {
  if (!fs.existsSync(envPath)) return;
  const lines = fs.readFileSync(envPath, 'utf8').split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eq = trimmed.indexOf('=');
    if (eq === -1) continue;
    const key = trimmed.slice(0, eq).trim();
    const value = trimmed.slice(eq + 1).trim().replace(/^["']|["']$/g, '');
    if (key && !process.env[key]) process.env[key] = value;
  }
}

function configuredProviders() {
  return providers.filter(provider => provider.key);
}

async function callWithFailover(prompt) {
  const failures = [];
  for (const provider of configuredProviders()) {
    for (const model of provider.models) {
      try {
        const text = await callProvider(provider, model, prompt);
        return { text, provider: provider.name, model };
      } catch (err) {
        failures.push(provider.name + '/' + model + ': ' + cleanError(err));
      }
    }
  }

  throw new Error('All configured AI providers failed. ' + failures.slice(-6).join(' | '));
}

async function callProvider(provider, model, prompt) {
  const headers = {
    'Content-Type': 'application/json',
    'Authorization': 'Bearer ' + provider.key,
    ...(provider.headers || {})
  };

  const resp = await fetch(provider.url, {
    method: 'POST',
    headers,
    body: JSON.stringify({
      model,
      messages: [
        { role: 'system', content: systemPrompt },
        { role: 'user', content: prompt }
      ],
      max_tokens: 4000,
      temperature: 0.1
    })
  });

  const dataText = await resp.text();
  if (!resp.ok) {
    throw new Error('HTTP ' + resp.status + ': ' + dataText.slice(0, 240));
  }

  let data;
  try {
    data = JSON.parse(dataText);
  } catch {
    throw new Error('Invalid JSON response');
  }

  const text = data.choices?.[0]?.message?.content || '';
  if (!text.trim()) throw new Error('Empty model response');
  return text;
}

async function detectLocalTools() {
  const tools = [
    { name: 'jadx', command: 'jadx', args: ['--version'], installHint: 'Install jadx and add jadx/bin to PATH.' },
    { name: 'apktool', command: 'apktool', args: ['--version'], installHint: 'Install apktool and add it to PATH.' },
    { name: 'zipalign', command: 'zipalign', args: ['-h'], installHint: 'Install Android SDK Build Tools and add build-tools to PATH.' },
    { name: 'apksigner', command: 'apksigner', args: ['--version'], installHint: 'Install Android SDK Build Tools and add build-tools to PATH.' },
    { name: 'adb', command: 'adb', args: ['version'], installHint: 'Install Android Platform Tools and add platform-tools to PATH.' },
    { name: 'frida', command: 'frida', args: ['--version'], installHint: 'Install with: pip install frida-tools.' }
  ];

  const results = [];
  for (const tool of tools) {
    results.push(await detectOneTool(tool));
  }
  return { checkedAt: new Date().toISOString(), tools: results };
}

async function detectOneTool(tool) {
  const found = await whereTool(tool.command);
  if (!found.installed) {
    return {
      name: tool.name,
      installed: false,
      path: null,
      version: null,
      installHint: tool.installHint,
      error: found.error || 'Tool was not found on PATH.'
    };
  }

  const version = await execTool(tool.command, tool.args || []);
  return {
    name: tool.name,
    installed: true,
    path: found.path,
    version: version.ok ? version.output.split(/\r?\n/)[0].slice(0, 160) : null,
    installHint: tool.installHint,
    error: version.ok ? null : version.error
  };
}

function whereTool(command) {
  const locator = process.platform === 'win32' ? 'where.exe' : 'which';
  return new Promise(resolve => {
    execFile(locator, [command], { timeout: 3000, windowsHide: true }, (err, stdout, stderr) => {
      if (err) {
        resolve({ installed: false, path: null, error: cleanError(stderr || err) });
        return;
      }
      const first = String(stdout || '').split(/\r?\n/).map(line => line.trim()).filter(Boolean)[0] || null;
      resolve({ installed: !!first, path: first, error: null });
    });
  });
}

function execTool(command, args) {
  return new Promise(resolve => {
    execFile(command, args, { timeout: 5000, windowsHide: true }, (err, stdout, stderr) => {
      const output = String(stdout || stderr || '').trim();
      if (err && !output) {
        resolve({ ok: false, output: '', error: cleanError(err) });
        return;
      }
      resolve({ ok: true, output: output || 'installed', error: err ? cleanError(err) : null });
    });
  });
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    let data = '';
    req.on('data', chunk => {
      data += chunk;
      if (data.length > 1024 * 1024) {
        req.destroy();
        reject(new Error('Request too large'));
      }
    });
    req.on('end', () => {
      try {
        resolve(data ? JSON.parse(data) : {});
      } catch {
        reject(new Error('Invalid JSON body'));
      }
    });
    req.on('error', reject);
  });
}

function readBinary(req, limit) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', chunk => {
      size += chunk.length;
      if (size > limit) {
        req.destroy();
        reject(new Error('APK is too large. Limit is ' + Math.round(limit / 1024 / 1024) + ' MB.'));
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

function scanApk(buffer, fileName) {
  const entries = readZipEntries(buffer);
  const names = entries.map(entry => entry.name);
  const sha256 = crypto.createHash('sha256').update(buffer).digest('hex');
  const dexEntries = entries.filter(entry => /^classes.*\.dex$/i.test(entry.name));
  const nativeLibs = names.filter(name => /^lib\/[^/]+\/[^/]+\.so$/i.test(name));
  const abis = unique(nativeLibs.map(name => name.split('/')[1]).filter(Boolean));
  const certificateFiles = names.filter(name => /^META-INF\/.+\.(RSA|DSA|EC|SF)$/i.test(name));
  const signingInfo = summarizeSigningInfo(certificateFiles, names);
  const interestingFiles = names.filter(name =>
    /AndroidManifest\.xml$|resources\.arsc$|network_security_config|firebase|google-services|strings\.xml|\.json$|\.properties$/i.test(name)
  ).slice(0, 80);
  const manifestEntry = entries.find(entry => entry.name === 'AndroidManifest.xml');
  const manifestData = manifestEntry ? extractZipEntry(buffer, manifestEntry) : null;
  const manifest = parseAndroidManifest(manifestData);
  const networkConfigEntry = findNetworkSecurityConfigEntry(entries, manifest.networkSecurityConfig);
  const networkSecurityConfig = parseNetworkSecurityConfig(
    networkConfigEntry ? extractZipEntry(buffer, networkConfigEntry) : null,
    networkConfigEntry?.name || manifest.networkSecurityConfig || null
  );

  let scannedText = '';
  let scannedFiles = 0;
  let scannedBytes = 0;
  const maxScannedBytes = 18 * 1024 * 1024;

  for (const entry of entries) {
    if (scannedBytes >= maxScannedBytes) break;
    if (!shouldScanEntry(entry.name)) continue;

    const data = extractZipEntry(buffer, entry);
    if (!data || !data.length) continue;
    scannedBytes += data.length;
    scannedFiles++;
    scannedText += '\n\n--- ' + entry.name + ' ---\n' + extractStrings(data).slice(0, 500000);
  }

  const allUrls = unique(matchAll(scannedText, /https?:\/\/[^\s"'<>\\)\]}]+/gi).map(cleanUrl)).slice(0, 180);
  const urls = allUrls.filter(isRuntimeEndpoint).slice(0, 120);
  const referenceUrls = allUrls.filter(url => !isRuntimeEndpoint(url)).slice(0, 80);
  const permissions = unique([...(manifest.permissions || []), ...matchAll(scannedText, /android\.permission\.[A-Z0-9_]+/g)]).slice(0, 140);
  const packageCandidates = unique(matchAll(scannedText, /\b[a-zA-Z][\w$]*(?:\.[a-zA-Z_][\w$]*){2,}\b/g)
    .filter(value => !value.startsWith('android.permission.') && !value.startsWith('java.') && !value.startsWith('kotlin.')))
    .slice(0, 60);
  const secrets = findSecrets(scannedText).slice(0, 80);
  const libraries = detectLibraries(scannedText, names).slice(0, 120);
  const securitySignals = {
    storage: findSignals(scannedText, storageSignalDefinitions()).slice(0, 80),
    webview: findSignals(scannedText, webviewSignalDefinitions()).slice(0, 80),
    crypto: findSignals(scannedText, cryptoSignalDefinitions()).slice(0, 80),
    ipc: findSignals(scannedText, ipcSignalDefinitions()).slice(0, 80)
  };
  const cleartextUrls = urls.filter(url => url.toLowerCase().startsWith('http://'));
  const manifestStrings = unique([
    ...matchAll(scannedText, /(?:debuggable|allowBackup|usesCleartextTraffic|networkSecurityConfig|exported|android:theme|android:name)/gi),
    ...(manifest.flags || [])
  ]);

  const findingHints = [];
  if (secrets.length) findingHints.push('Hardcoded secret-like values found in APK strings.');
  if (cleartextUrls.length) findingHints.push('Cleartext HTTP endpoints found.');
  if (permissions.some(isDangerousPermission)) findingHints.push('Dangerous Android permissions found.');
  if (securitySignals.storage.length) findingHints.push('Sensitive storage API strings found.');
  if (securitySignals.webview.length) findingHints.push('WebView security-relevant API strings found.');
  if (securitySignals.crypto.length) findingHints.push('Crypto API or weak algorithm strings found.');
  if (libraries.length) findingHints.push('Third-party SDK/library fingerprints found.');
  if (nativeLibs.length) findingHints.push('Native libraries present; review JNI attack surface.');
  if (!certificateFiles.length) findingHints.push('No signing certificate metadata found in ZIP listing.');
  if (!names.includes('AndroidManifest.xml')) findingHints.push('AndroidManifest.xml was not found in the APK root.');

  return {
    fileName,
    size: buffer.length,
    sha256,
    isZip: true,
    entryCount: entries.length,
    hasManifest: names.includes('AndroidManifest.xml'),
    dexFiles: dexEntries.map(entry => entry.name),
    nativeLibs: nativeLibs.slice(0, 100),
    abis,
    certificateFiles,
    signingInfo,
    networkSecurityConfig,
    interestingFiles,
    scannedFiles,
    scannedBytes,
    permissions,
    urls,
    allUrls,
    referenceUrls,
    cleartextUrls,
    secrets,
    libraries,
    securitySignals,
    packageCandidates,
    manifest,
    manifestStrings,
    findingHints,
    entrySamples: names.slice(0, 120)
  };
}

function parseAndroidManifest(buffer) {
  const empty = {
    parsed: false,
    packageName: null,
    versionCode: null,
    versionName: null,
    minSdk: null,
    targetSdk: null,
    permissions: [],
    debuggable: null,
    backupAllowed: null,
    usesCleartextTraffic: null,
    networkSecurityConfig: null,
    exportedComponents: [],
    raw: 'AndroidManifest.xml could not be decoded by the built-in parser.',
    flags: []
  };
  if (!buffer || !buffer.length) return empty;

  const textManifest = tryParseTextManifest(buffer);
  if (textManifest) return textManifest;

  try {
    return parseBinaryAndroidManifest(buffer);
  } catch (err) {
    return { ...empty, raw: 'AndroidManifest.xml is present but binary XML parsing failed: ' + cleanError(err) };
  }
}

function tryParseTextManifest(buffer) {
  const text = buffer.toString('utf8');
  if (!/<manifest[\s>]/i.test(text)) return null;
  const manifestTag = (text.match(/<manifest\b[^>]*>/i) || [''])[0];
  const usesSdkTag = (text.match(/<uses-sdk\b[^>]*>/i) || [''])[0];
  const appTag = (text.match(/<application\b[^>]*>/i) || [''])[0];
  const permissions = unique(matchAll(text, /<uses-permission\b[^>]*(?:android:)?name=["']([^"']+)["'][^>]*>/gi).map(match => {
    const m = match.match(/(?:android:)?name=["']([^"']+)["']/i);
    return m && m[1];
  }));
  const exportedComponents = extractTextExportedComponents(text);
  const info = {
    parsed: true,
    packageName: attrFromTag(manifestTag, 'package'),
    versionCode: attrFromTag(manifestTag, 'versionCode'),
    versionName: attrFromTag(manifestTag, 'versionName'),
    minSdk: attrFromTag(usesSdkTag, 'minSdkVersion'),
    targetSdk: attrFromTag(usesSdkTag, 'targetSdkVersion'),
    permissions,
    debuggable: attrBool(appTag, 'debuggable') === true,
    backupAllowed: attrBool(appTag, 'allowBackup'),
    usesCleartextTraffic: attrBool(appTag, 'usesCleartextTraffic'),
    networkSecurityConfig: attrFromTag(appTag, 'networkSecurityConfig'),
    exportedComponents,
    raw: compactManifestText(text, 12000),
    flags: []
  };
  info.flags = manifestFlags(info);
  return info;
}

function attrFromTag(tag, name) {
  const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const re = new RegExp('(?:android:)?' + escaped + '=["\\\']([^"\\\']+)["\\\']', 'i');
  const match = tag.match(re);
  return match ? match[1] : null;
}

function attrBool(tag, name) {
  const value = attrFromTag(tag, name);
  if (value == null) return null;
  return /^true$/i.test(String(value));
}

function extractTextExportedComponents(text) {
  const components = [];
  const re = /<(activity|activity-alias|service|receiver|provider)\b[^>]*>/gi;
  for (const tag of matchAll(text, re)) {
    if (attrBool(tag, 'exported') === true) {
      components.push({
        type: (tag.match(/^<([^\s>]+)/) || [null, 'component'])[1],
        name: attrFromTag(tag, 'name') || 'unknown',
        exported: true,
        permission: attrFromTag(tag, 'permission')
      });
    }
  }
  return components;
}

function parseBinaryAndroidManifest(buffer) {
  const strings = [];
  const stack = [];
  const permissions = [];
  const exportedComponents = [];
  const tagsForRaw = [];
  const info = {
    parsed: true,
    packageName: null,
    versionCode: null,
    versionName: null,
    minSdk: null,
    targetSdk: null,
    permissions,
    debuggable: false,
    backupAllowed: null,
    usesCleartextTraffic: null,
    networkSecurityConfig: null,
    exportedComponents,
    raw: '',
    flags: []
  };

  let ptr = buffer.readUInt16LE(0) === 0x0003 ? 8 : 0;
  while (ptr + 8 <= buffer.length) {
    const type = buffer.readUInt16LE(ptr);
    const chunkSize = buffer.readUInt32LE(ptr + 4);
    if (!chunkSize || ptr + chunkSize > buffer.length) break;

    if (type === 0x0001) {
      strings.splice(0, strings.length, ...parseStringPool(buffer, ptr));
    } else if (type === 0x0102) {
      const tag = strings[buffer.readUInt32LE(ptr + 20)] || 'unknown';
      const attrCount = buffer.readUInt16LE(ptr + 28);
      const attrs = {};
      for (let i = 0; i < attrCount; i++) {
        const off = ptr + 36 + i * 20;
        const name = strings[buffer.readUInt32LE(off + 4)] || ('attr_' + i);
        attrs[name] = decodeXmlAttribute(buffer, off, strings);
      }
      consumeManifestTag(info, tag, attrs, stack, tagsForRaw);
    } else if (type === 0x0103) {
      const tag = strings[buffer.readUInt32LE(ptr + 20)] || 'unknown';
      const last = stack.pop();
      if (shouldKeepRawTag(tag, last?.attrs || {})) tagsForRaw.push({ tag, close: true });
    }

    ptr += chunkSize;
  }

  info.raw = buildManifestPreview(tagsForRaw);
  info.flags = manifestFlags(info);
  return info;
}

function parseStringPool(buffer, offset) {
  const stringCount = buffer.readUInt32LE(offset + 8);
  const flags = buffer.readUInt32LE(offset + 16);
  const stringsStart = buffer.readUInt32LE(offset + 20);
  const isUtf8 = (flags & 0x00000100) !== 0;
  const strings = [];

  for (let i = 0; i < stringCount; i++) {
    const stringOffset = buffer.readUInt32LE(offset + 28 + i * 4);
    const pos = offset + stringsStart + stringOffset;
    strings.push(isUtf8 ? readUtf8PoolString(buffer, pos) : readUtf16PoolString(buffer, pos));
  }
  return strings;
}

function readUtf8PoolString(buffer, pos) {
  const firstLen = readLength8(buffer, pos);
  const secondLen = readLength8(buffer, firstLen.next);
  return buffer.toString('utf8', secondLen.next, secondLen.next + secondLen.value);
}

function readUtf16PoolString(buffer, pos) {
  const len = readLength16(buffer, pos);
  return buffer.toString('utf16le', len.next, len.next + len.value * 2);
}

function readLength8(buffer, pos) {
  let value = buffer[pos];
  if (value & 0x80) {
    value = ((value & 0x7f) << 8) | buffer[pos + 1];
    return { value, next: pos + 2 };
  }
  return { value, next: pos + 1 };
}

function readLength16(buffer, pos) {
  let value = buffer.readUInt16LE(pos);
  if (value & 0x8000) {
    value = ((value & 0x7fff) << 16) | buffer.readUInt16LE(pos + 2);
    return { value, next: pos + 4 };
  }
  return { value, next: pos + 2 };
}

function decodeXmlAttribute(buffer, attrOffset, strings) {
  const rawValue = buffer.readUInt32LE(attrOffset + 8);
  const dataType = buffer[attrOffset + 15];
  const data = buffer.readUInt32LE(attrOffset + 16);

  if (rawValue !== 0xffffffff && strings[rawValue] != null) return strings[rawValue];
  if (dataType === 0x03) return strings[data] || '';
  if (dataType === 0x12) return data !== 0;
  if (dataType === 0x10) return data;
  if (dataType === 0x11) return '0x' + data.toString(16);
  if (dataType === 0x01) return '@0x' + data.toString(16);
  return data;
}

function consumeManifestTag(info, tag, attrs, stack, tagsForRaw) {
  stack.push({ tag, attrs });
  if (tag === 'manifest') {
    info.packageName = stringOrNull(attrs.package) || info.packageName;
    info.versionCode = valueOrNull(attrs.versionCode) || info.versionCode;
    info.versionName = stringOrNull(attrs.versionName) || info.versionName;
  } else if (tag === 'uses-sdk') {
    info.minSdk = valueOrNull(attrs.minSdkVersion) || info.minSdk;
    info.targetSdk = valueOrNull(attrs.targetSdkVersion) || info.targetSdk;
  } else if (tag === 'uses-permission' || tag === 'uses-permission-sdk-23') {
    const permission = stringOrNull(attrs.name);
    if (permission) info.permissions.push(permission);
  } else if (tag === 'application') {
    if (attrs.debuggable != null) info.debuggable = attrs.debuggable === true;
    if (attrs.allowBackup != null) info.backupAllowed = attrs.allowBackup === true;
    if (attrs.usesCleartextTraffic != null) info.usesCleartextTraffic = attrs.usesCleartextTraffic === true;
    if (attrs.networkSecurityConfig != null) info.networkSecurityConfig = String(attrs.networkSecurityConfig);
  } else if (/^(activity|activity-alias|service|receiver|provider)$/.test(tag)) {
    const exported = attrs.exported === true;
    const name = stringOrNull(attrs.name);
    if (exported) {
      info.exportedComponents.push({
        type: tag,
        name: name || 'unknown',
        exported: true,
        permission: stringOrNull(attrs.permission)
      });
    }
  }

  if (shouldKeepRawTag(tag, attrs)) tagsForRaw.push({ tag, attrs, close: false });
}

function shouldKeepRawTag(tag, attrs) {
  return tag === 'manifest' ||
    tag === 'uses-sdk' ||
    tag === 'uses-permission' ||
    tag === 'uses-permission-sdk-23' ||
    tag === 'application' ||
    (/^(activity|activity-alias|service|receiver|provider)$/.test(tag) && attrs.exported === true);
}

function valueOrNull(value) {
  return value == null || value === '' ? null : value;
}

function stringOrNull(value) {
  return typeof value === 'string' && value ? value : null;
}

function buildManifestPreview(tags) {
  if (!tags.length) return 'AndroidManifest.xml parsed, but no representative tags were extracted.';
  const lines = [];
  let depth = 0;
  for (const item of tags) {
    if (item.close) {
      depth = Math.max(0, depth - 1);
      lines.push('  '.repeat(depth) + '</' + item.tag + '>');
      continue;
    }
    const attrs = Object.entries(item.attrs || {})
      .filter(([name, value]) => value != null && name !== 'label' && name !== 'icon' && name !== 'theme')
      .slice(0, 12)
      .map(([name, value]) => name + '="' + String(value).replace(/"/g, '&quot;') + '"')
      .join(' ');
    lines.push('  '.repeat(depth) + '<' + item.tag + (attrs ? ' ' + attrs : '') + '>');
    if (!/^uses-/.test(item.tag)) depth++;
  }
  return lines.slice(0, 220).join('\n');
}

function compactManifestText(text, maxLen) {
  return text.replace(/\s+/g, ' ').replace(/>\s+</g, '>\n<').trim().slice(0, maxLen);
}

function manifestFlags(info) {
  const flags = [];
  if (info.debuggable) flags.push('debuggable');
  if (info.backupAllowed) flags.push('allowBackup');
  if (info.usesCleartextTraffic) flags.push('usesCleartextTraffic');
  if (info.networkSecurityConfig) flags.push('networkSecurityConfig');
  if (info.exportedComponents?.length) flags.push('exported');
  return flags;
}

function summarizeSigningInfo(certificateFiles, names) {
  const certBlocks = certificateFiles.filter(name => /\.(RSA|DSA|EC)$/i.test(name));
  const signatureFiles = certificateFiles.filter(name => /\.SF$/i.test(name));
  const manifestFiles = names.filter(name => /^META-INF\/MANIFEST\.MF$/i.test(name));
  return {
    certificateFiles,
    certBlocks,
    signatureFiles,
    manifestFiles,
    hasJarSignatureFiles: certBlocks.length > 0 && signatureFiles.length > 0,
    schemeHint: certBlocks.length || signatureFiles.length
      ? 'JAR signature metadata present; APK Signature Scheme v2/v3 details require apksigner verification.'
      : 'No META-INF signing files found in ZIP listing; verify with apksigner.'
  };
}

function findNetworkSecurityConfigEntry(entries, manifestValue) {
  const normalizedHint = String(manifestValue || '').replace(/^@xml\//, '').replace(/^res\/xml\//, '').replace(/\.xml$/i, '');
  if (normalizedHint) {
    const hinted = entries.find(entry => new RegExp('^res/xml/' + escapeRegExp(normalizedHint) + '\\.xml$', 'i').test(entry.name));
    if (hinted) return hinted;
  }
  return entries.find(entry => /^res\/xml\/.*network.*security.*\.xml$/i.test(entry.name)) ||
    entries.find(entry => /(^|\/)network_security_config\.xml$/i.test(entry.name)) ||
    null;
}

function parseNetworkSecurityConfig(buffer, fileName) {
  const empty = {
    found: false,
    file: fileName || null,
    cleartextPermitted: null,
    domains: [],
    raw: null,
    note: fileName ? 'Network security config reference was declared, but the XML file could not be decoded.' : null
  };
  if (!buffer || !buffer.length) return empty;

  const ascii = buffer.toString('utf8');
  const text = /<network-security-config|<domain-config|<base-config/i.test(ascii) ? ascii : extractStrings(buffer);
  const cleartextValues = matchAll(text, /cleartextTrafficPermitted\s*=\s*["']?(true|false)["']?/gi)
    .map(value => /true/i.test(value));
  const domains = unique([
    ...matchAll(text, /<domain\b[^>]*>([^<]+)<\/domain>/gi).map(value => value.replace(/<[^>]+>/g, '').trim()),
    ...matchAll(text, /\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b/gi)
  ])
    .map(value => value.toLowerCase())
    .filter(value => !/^android\.|schemas\.android\.com$/.test(value))
    .slice(0, 80);

  return {
    found: true,
    file: fileName || 'network security config',
    cleartextPermitted: cleartextValues.length ? cleartextValues.some(Boolean) : null,
    domains,
    raw: compactManifestText(text, 8000),
    note: cleartextValues.length
      ? 'Network security config was decoded from APK resources.'
      : 'Network security config was found; cleartext policy was not explicit in decoded strings.'
  };
}

function escapeRegExp(value) {
  return String(value).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function readZipEntries(buffer) {
  const eocdOffset = findEndOfCentralDirectory(buffer);
  if (eocdOffset === -1) throw new Error('Invalid APK: ZIP end record not found.');

  const totalEntries = buffer.readUInt16LE(eocdOffset + 10);
  const centralOffset = buffer.readUInt32LE(eocdOffset + 16);
  const entries = [];
  let ptr = centralOffset;

  for (let i = 0; i < totalEntries && ptr + 46 <= buffer.length; i++) {
    if (buffer.readUInt32LE(ptr) !== 0x02014b50) break;
    const method = buffer.readUInt16LE(ptr + 10);
    const compressedSize = buffer.readUInt32LE(ptr + 20);
    const uncompressedSize = buffer.readUInt32LE(ptr + 24);
    const fileNameLength = buffer.readUInt16LE(ptr + 28);
    const extraLength = buffer.readUInt16LE(ptr + 30);
    const commentLength = buffer.readUInt16LE(ptr + 32);
    const localOffset = buffer.readUInt32LE(ptr + 42);
    const name = buffer.toString('utf8', ptr + 46, ptr + 46 + fileNameLength).replace(/\\/g, '/');
    entries.push({ name, method, compressedSize, uncompressedSize, localOffset });
    ptr += 46 + fileNameLength + extraLength + commentLength;
  }

  if (!entries.length) throw new Error('Invalid APK: no ZIP entries found.');
  return entries;
}

function findEndOfCentralDirectory(buffer) {
  const min = Math.max(0, buffer.length - 22 - 0xffff);
  for (let i = buffer.length - 22; i >= min; i--) {
    if (buffer.readUInt32LE(i) === 0x06054b50) return i;
  }
  return -1;
}

function extractZipEntry(zipBuffer, entry) {
  if (entry.compressedSize > 8 * 1024 * 1024 || entry.uncompressedSize > 16 * 1024 * 1024) return null;
  const ptr = entry.localOffset;
  if (ptr + 30 > zipBuffer.length || zipBuffer.readUInt32LE(ptr) !== 0x04034b50) return null;
  const fileNameLength = zipBuffer.readUInt16LE(ptr + 26);
  const extraLength = zipBuffer.readUInt16LE(ptr + 28);
  const dataStart = ptr + 30 + fileNameLength + extraLength;
  const dataEnd = dataStart + entry.compressedSize;
  if (dataEnd > zipBuffer.length) return null;

  const compressed = zipBuffer.subarray(dataStart, dataEnd);
  try {
    if (entry.method === 0) return compressed;
    if (entry.method === 8) return zlib.inflateRawSync(compressed, { maxOutputLength: 16 * 1024 * 1024 });
  } catch {
    return null;
  }
  return null;
}

function shouldScanEntry(name) {
  return /^classes.*\.dex$/i.test(name) ||
    /AndroidManifest\.xml$|resources\.arsc$|network_security_config|firebase|google-services|strings\.xml|\.json$|\.properties$|\.txt$|\.xml$/i.test(name) ||
    /^assets\//i.test(name);
}

function extractStrings(buffer) {
  const ascii = buffer.toString('latin1').match(/[\x20-\x7e]{4,}/g) || [];
  const utf16 = [];
  let current = '';
  for (let i = 0; i + 1 < buffer.length; i += 2) {
    const code = buffer.readUInt16LE(i);
    if (code >= 32 && code <= 126) {
      current += String.fromCharCode(code);
    } else {
      if (current.length >= 4) utf16.push(current);
      current = '';
    }
  }
  if (current.length >= 4) utf16.push(current);
  return ascii.concat(utf16).join('\n');
}

function findSecrets(text) {
  const patterns = [
    ['Google API Key Candidate', /AIza[0-9A-Za-z_-]{20,}/g, 'HIGH'],
    ['AWS Access Key Candidate', /AKIA[0-9A-Z]{16}/g, 'HIGH'],
    ['JWT Candidate', /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g, 'HIGH'],
    ['Private Key Marker', /-----BEGIN [A-Z ]*PRIVATE KEY-----/g, 'CRITICAL'],
    ['Slack Token Candidate', /xox[baprs]-[A-Za-z0-9-]{20,}/g, 'HIGH'],
    ['Generic Secret Assignment', /\b(?:api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|secret)["'\s]*[:=]["'\s]*([A-Za-z0-9._~+/=-]{20,})/gi, 'HIGH']
  ];
  const found = [];
  for (const [type, regex, severity] of patterns) {
    for (const value of matchAll(text, regex)) {
      if (type === 'Generic Secret Assignment' && !looksLikeSecretAssignment(value)) continue;
      found.push({ type, pattern: maskSecret(value), location: 'APK string table', severity });
    }
  }
  return uniqueObjects(found, item => item.type + ':' + item.pattern);
}

function findSignals(text, definitions) {
  const found = [];
  for (const def of definitions) {
    for (const value of matchAll(text, def.regex)) {
      found.push({
        type: def.type,
        pattern: String(value).slice(0, 180),
        severity: def.severity,
        location: 'APK string table',
        note: def.note
      });
    }
  }
  return uniqueObjects(found, item => item.type + ':' + item.pattern);
}

function detectLibraries(text, names) {
  const haystack = [text, ...(names || [])].join('\n');
  const definitions = [
    libDef('Firebase', 'Cloud / Google', /\b(?:com\.google\.firebase|firebase-|FirebaseApp|FirebaseMessaging|FirebaseCrashlytics)\b/g, 'Review Firebase services, FCM tokens, remote config, analytics, and crash reporting exposure.'),
    libDef('Google Play Services', 'Google SDK', /\b(?:com\.google\.android\.gms|play-services|GoogleApiClient)\b/g, 'Review Google SDK usage, auth scopes, maps/location, and API key restrictions.'),
    libDef('Sentry', 'Telemetry', /\b(?:io\.sentry|sentry\.properties|SentryAndroid|new-sentry)\b/g, 'Review DSN exposure, PII scrubbing, and environment separation.'),
    libDef('OkHttp', 'Networking', /\b(?:okhttp3|okhttp|OkHttpClient|CertificatePinner)\b/g, 'Review TLS configuration, interceptors, logging, and certificate pinning.'),
    libDef('Retrofit', 'Networking', /\b(?:retrofit2|Retrofit\$Builder|retrofit)\b/g, 'Review API interfaces, auth headers, and endpoint construction.'),
    libDef('Volley', 'Networking', /\b(?:com\.android\.volley|RequestQueue|StringRequest)\b/g, 'Review request handling and TLS behavior.'),
    libDef('Gson', 'Serialization', /\b(?:com\.google\.gson|GsonBuilder|fromJson|toJson)\b/g, 'Review unsafe parsing and sensitive model serialization.'),
    libDef('Moshi', 'Serialization', /\b(?:com\.squareup\.moshi|Moshi\.Builder)\b/g, 'Review parsing and sensitive model serialization.'),
    libDef('SQLCipher', 'Storage / Crypto', /\b(?:net\.sqlcipher|android-database-sqlcipher|SQLCipher)\b/g, 'Review database key management and migration behavior.'),
    libDef('Room', 'Storage', /\b(?:androidx\.room|RoomDatabase|room-runtime)\b/g, 'Review database encryption and sensitive table storage.'),
    libDef('Glide', 'Media', /\b(?:com\.bumptech\.glide|GlideApp|Glide\.with)\b/g, 'Review image loading from untrusted URLs and cache sensitivity.'),
    libDef('Picasso', 'Media', /\b(?:com\.squareup\.picasso|Picasso\.with|Picasso\.get)\b/g, 'Review image loading from untrusted URLs and cache sensitivity.'),
    libDef('Razorpay', 'Payments', /\b(?:com\.razorpay|Razorpay|Checkout\.open)\b/g, 'Review payment callback validation and key exposure.'),
    libDef('Stripe', 'Payments', /\b(?:com\.stripe|StripeSdk|PaymentSheet)\b/g, 'Review publishable keys, ephemeral keys, and backend payment validation.'),
    libDef('Facebook SDK', 'Social / Analytics', /\b(?:com\.facebook|FacebookSdk|AppEventsLogger)\b/g, 'Review app events, login scopes, and token handling.'),
    libDef('AppsFlyer', 'Attribution', /\b(?:com\.appsflyer|AppsFlyerLib)\b/g, 'Review attribution IDs, privacy settings, and secret exposure.'),
    libDef('Branch', 'Deep Links', /\b(?:io\.branch|Branch\.getInstance|branch_key)\b/g, 'Review link routing, auth bypass, and branch key exposure.'),
    libDef('Mixpanel', 'Analytics', /\b(?:com\.mixpanel|MixpanelAPI)\b/g, 'Review analytics token exposure and PII tracking.'),
    libDef('OneSignal', 'Push / Messaging', /\b(?:com\.onesignal|OneSignal)\b/g, 'Review push notification data and user identifiers.'),
    libDef('Datadog', 'Telemetry', /\b(?:com\.datadog|Datadog\.initialize)\b/g, 'Review logs, RUM data, and token exposure.'),
    libDef('Bugsnag', 'Telemetry', /\b(?:com\.bugsnag|Bugsnag)\b/g, 'Review crash payload scrubbing and API key exposure.'),
    libDef('WebRTC', 'Realtime Media', /\b(?:org\.webrtc|PeerConnectionFactory|libwebrtc)\b/g, 'Review media permissions, signaling endpoints, and TURN/STUN credentials.')
  ];

  const found = [];
  for (const def of definitions) {
    const matches = matchAll(haystack, def.regex).slice(0, 8);
    if (!matches.length) continue;
    found.push({
      name: def.name,
      category: def.category,
      confidence: matches.length > 2 ? 'high' : 'medium',
      evidence: unique(matches).slice(0, 6),
      version: detectLibraryVersion(haystack, def.name),
      note: def.note,
      risk: libraryRisk(def.name, def.category)
    });
  }
  return uniqueObjects(found, item => item.name);
}

function libDef(name, category, regex, note) {
  return { name, category, regex, note };
}

function detectLibraryVersion(text, name) {
  const safe = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/\s+/g, '[-_. ]?');
  const nearName = new RegExp(safe + '[^\\n\\r]{0,80}?([0-9]+\\.[0-9]+(?:\\.[0-9A-Za-z-]+)?)', 'i');
  const match = String(text || '').match(nearName);
  return match ? match[1] : null;
}

function libraryRisk(name, category) {
  if (/Payments|Storage|Networking|Realtime/.test(category)) return 'Review';
  if (/Telemetry|Analytics|Attribution/.test(category)) return 'Privacy';
  if (/Deep Links/.test(category)) return 'Routing';
  if (/Google|Cloud/.test(category)) return 'Config';
  return 'Informational';
}

function storageSignalDefinitions() {
  return [
    { type: 'World-readable storage API', regex: /\bMODE_WORLD_(?:READABLE|WRITEABLE)\b/g, severity: 'HIGH', note: 'Legacy world-readable storage is unsafe if reachable.' },
    { type: 'SharedPreferences usage', regex: /\b(?:SharedPreferences|PreferenceManager|getSharedPreferences)\b/g, severity: 'INFO', note: 'Review stored values for tokens, OTPs, sessions, and PII.' },
    { type: 'External storage access', regex: /\b(?:getExternalStorageDirectory|getExternalFilesDir|Environment\.getExternalStorage|externalCacheDir)\b/g, severity: 'MEDIUM', note: 'External storage can expose app data on older Android or shared media paths.' },
    { type: 'SQLite database usage', regex: /\b(?:SQLiteDatabase|SQLiteOpenHelper|RoomDatabase|\.db\b|\.sqlite\b)\b/g, severity: 'INFO', note: 'Review local database encryption and sensitive tables.' },
    { type: 'Secure storage hint', regex: /\b(?:EncryptedSharedPreferences|AndroidKeyStore|SQLCipher|KeyStore)\b/g, severity: 'INFO', note: 'Security-positive storage signal; verify implementation details.' }
  ];
}

function webviewSignalDefinitions() {
  return [
    { type: 'WebView bridge API', regex: /\baddJavascriptInterface\b/g, severity: 'HIGH', note: 'Bridge exposure can be exploitable if untrusted content is loaded.' },
    { type: 'WebView JavaScript enabled', regex: /\bsetJavaScriptEnabled\b/g, severity: 'MEDIUM', note: 'JavaScript is normal for many WebViews but risky with untrusted content.' },
    { type: 'WebView file access', regex: /\b(?:setAllowFileAccess|setAllowFileAccessFromFileURLs|setAllowUniversalAccessFromFileURLs)\b/g, severity: 'HIGH', note: 'File access settings need strict review.' },
    { type: 'WebView mixed content', regex: /\b(?:MIXED_CONTENT_ALWAYS_ALLOW|setMixedContentMode)\b/g, severity: 'MEDIUM', note: 'Mixed content can downgrade HTTPS protection.' },
    { type: 'WebView URL override', regex: /\b(?:shouldOverrideUrlLoading|loadUrl|WebViewClient)\b/g, severity: 'INFO', note: 'Review URL allowlists, deeplinks, and intent handling.' }
  ];
}

function cryptoSignalDefinitions() {
  return [
    { type: 'Weak block mode', regex: /\bAES\/ECB(?:\/[A-Z0-9]+)?\b/g, severity: 'HIGH', note: 'ECB mode leaks structure and should not protect sensitive data.' },
    { type: 'Legacy cipher', regex: /\b(?:DES|DESede|RC4)\b/g, severity: 'HIGH', note: 'Legacy ciphers are usually not acceptable for sensitive data.' },
    { type: 'Weak hash', regex: /\b(?:MD5|SHA-1|SHA1)\b/g, severity: 'MEDIUM', note: 'Weak hashes are risky for integrity, signatures, and password flows.' },
    { type: 'Cipher construction', regex: /\b(?:Cipher\.getInstance|IvParameterSpec|SecretKeySpec)\b/g, severity: 'INFO', note: 'Review mode, IV randomness, padding, and key management.' },
    { type: 'Weak random candidate', regex: /\bnew\s+Random\s*\(|java\.util\.Random\b/g, severity: 'MEDIUM', note: 'java.util.Random is not suitable for secrets or tokens.' }
  ];
}

function ipcSignalDefinitions() {
  return [
    { type: 'Intent handling', regex: /\b(?:intent-filter|ACTION_VIEW|Intent\.parseUri|startActivityForResult)\b/g, severity: 'INFO', note: 'Review exported flows and untrusted intent input.' },
    { type: 'Deep link scheme/host', regex: /\b(?:android:scheme|android:host|deeplink|appLink|applink)\b/gi, severity: 'INFO', note: 'Review deep link verification and auth bypass risk.' },
    { type: 'Content provider usage', regex: /\b(?:ContentProvider|content:\/\/|FileProvider)\b/g, severity: 'INFO', note: 'Review provider export, grants, path traversal, and MIME handling.' }
  ];
}

function looksLikeSecretAssignment(value) {
  const rhs = String(value).split(/[:=]/).slice(1).join('=').trim().replace(/^["']|["']$/g, '');
  if (rhs.length < 20) return false;
  if (/^[A-Z0-9_]+$/.test(rhs)) return false;
  return /[0-9]/.test(rhs) && /[A-Za-z]/.test(rhs);
}

function isDangerousPermission(permission) {
  return /(READ|WRITE|ACCESS_FINE|ACCESS_COARSE|CAMERA|RECORD_AUDIO|SMS|CONTACTS|CALENDAR|CALL|LOCATION|PHONE|BLUETOOTH|NOTIFICATION)/.test(permission);
}

function cleanUrl(url) {
  return url.replace(/[),.;\]}]+$/g, '');
}

function isRuntimeEndpoint(url) {
  try {
    const parsed = new URL(url);
    const host = parsed.hostname.toLowerCase().replace(/^www\./, '');
    const pathName = parsed.pathname.toLowerCase();
    if (!/^https?:$/.test(parsed.protocol)) return false;
    if (host === 'schemas.android.com' || host === 'w3.org' || host.endsWith('.w3.org')) return false;
    if (host === 'apache.org' || host.endsWith('.apache.org')) return false;
    if (host === 'github.com' || host.endsWith('.github.com')) return false;
    if (host === 'play.google.com' && pathName.startsWith('/store')) return false;
    if (/\.(png|jpg|jpeg|gif|webp|svg|css|js|woff2?|ttf|otf)$/i.test(pathName)) return false;
    return true;
  } catch {
    return false;
  }
}

function maskSecret(value) {
  if (value.length <= 12) return value;
  return value.slice(0, 6) + '...' + value.slice(-4);
}

function matchAll(text, regex) {
  return Array.from(text.matchAll(regex), match => match[0]);
}

function unique(values) {
  return Array.from(new Set(values.filter(Boolean)));
}

function uniqueObjects(values, keyFn) {
  const seen = new Set();
  return values.filter(value => {
    const key = keyFn(value);
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

function serveFile(res, filePath) {
  if (!fs.existsSync(filePath) || !fs.statSync(filePath).isFile()) {
    return sendText(res, 404, 'Not found');
  }

  const ext = path.extname(filePath).toLowerCase();
  const types = {
    '.html': 'text/html; charset=utf-8',
    '.js': 'text/javascript; charset=utf-8',
    '.css': 'text/css; charset=utf-8',
    '.json': 'application/json; charset=utf-8'
  };
  res.writeHead(200, { 'Content-Type': types[ext] || 'application/octet-stream' });
  fs.createReadStream(filePath).pipe(res);
}

function resolveStaticPath(urlPath) {
  let requested;
  try {
    requested = decodeURIComponent(urlPath === '/' ? 'index.html' : urlPath);
  } catch {
    return null;
  }

  requested = requested.replace(/^\/+/, '');
  if (!requested || requested.includes('\0')) return null;

  const filePath = path.resolve(root, requested);
  const rootWithSep = root.endsWith(path.sep) ? root : root + path.sep;
  if (filePath !== root && !filePath.startsWith(rootWithSep)) return null;
  return filePath;
}

function safeRootFiles() {
  try {
    return fs.readdirSync(root)
      .filter(name => !name.startsWith('.') && !/^node_modules$/i.test(name))
      .slice(0, 40);
  } catch {
    return [];
  }
}

function sendJson(res, status, data) {
  setCorsHeaders(res);
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(data));
}

function sendText(res, status, text) {
  setCorsHeaders(res);
  res.writeHead(status, { 'Content-Type': 'text/plain; charset=utf-8' });
  res.end(text);
}

function setCorsHeaders(res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-File-Name');
  res.setHeader('Access-Control-Allow-Private-Network', 'true');
}

function cleanError(err) {
  let msg = err && err.message ? err.message : String(err);
  for (const provider of providers) {
    if (provider.key) msg = msg.split(provider.key).join('[redacted]');
  }
  return msg;
}
