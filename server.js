const express = require('express');
const rateLimit = require('express-rate-limit');
const path = require('path');

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '256kb' }));
app.use(express.static(path.join(__dirname, 'public')));

const OD_HOST = 'od.lk';
const FETCH_TIMEOUT_MS = 15000;
const MAX_DEPTH = 6;
const MAX_FILES = 5000;
const MAX_URLS_PER_REQUEST = 25;
const FOLDER_CONCURRENCY = 4;

function fetchWithTimeout(url, options = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
  return fetch(url, { ...options, signal: controller.signal }).finally(() => clearTimeout(timer));
}

// Only od.lk /fl/<id> (folder) and /f/<id> (single file) links are accepted.
// This allowlist is what keeps the service from being usable as an open SSRF proxy.
function parseOdLkUrl(raw) {
  let u;
  try {
    u = new URL(raw.trim());
  } catch {
    return null;
  }
  if (u.hostname !== OD_HOST) return null;
  const folderMatch = u.pathname.match(/^\/fl\/([A-Za-z0-9_-]+)\/?$/);
  if (folderMatch) return { type: 'folder', id: folderMatch[1], sourceUrl: raw.trim() };
  const fileMatch = u.pathname.match(/^\/f\/([A-Za-z0-9_-]+)\/?$/);
  if (fileMatch) return { type: 'file', id: fileMatch[1], sourceUrl: raw.trim() };
  return null;
}

async function getCsrfToken(pageUrl) {
  const res = await fetchWithTimeout(pageUrl, { headers: { 'User-Agent': 'Mozilla/5.0' } });
  if (!res.ok) throw new Error(`Failed to load ${pageUrl} (${res.status})`);
  const html = await res.text();
  const m = html.match(/data-csrftoken="([^"]*)"/);
  if (!m || !m[1]) throw new Error('Could not find CSRF token on page');
  return m[1];
}

async function loadFolderContent(folderId, token, offset) {
  const body = new URLSearchParams({
    action: 'files.load-folder-content',
    folder_id: folderId,
    with_breadcrumbs: '1',
    last_request_time: '0',
    public: '1',
    offset: String(offset),
    order_by: 'name',
    order_type: 'asc',
  });
  const res = await fetchWithTimeout(`https://${OD_HOST}/ajax`, {
    method: 'POST',
    headers: {
      'X-Ajax-CSRF-Token': token,
      'X-Requested-With': 'XMLHttpRequest',
      'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8',
      'User-Agent': 'Mozilla/5.0',
    },
    body: body.toString(),
  });
  if (!res.ok) throw new Error(`Folder content request failed (${res.status})`);
  const text = await res.text();
  let data;
  try {
    data = JSON.parse(text);
  } catch {
    throw new Error('Folder is not accessible (may require a password or be private)');
  }
  if (!data || (!data.Files && !data.Folders)) {
    throw new Error('Unexpected response loading folder content');
  }
  return data;
}

async function walkFolder(folderId, sourceUrl, recursive, ctx, depth, folderPathLabel) {
  if (ctx.fileCount >= MAX_FILES) return;
  if (depth > MAX_DEPTH) {
    ctx.errors.push(`Stopped recursing at max depth (${MAX_DEPTH}) under: ${folderPathLabel}`);
    return;
  }

  const folderPageUrl = `https://${OD_HOST}/fl/${folderId}`;
  const token = await getCsrfToken(folderPageUrl);

  let offset = 0;
  let folderName = folderPathLabel;
  let subfolders = [];
  const seenIds = new Set();

  for (;;) {
    const data = await loadFolderContent(folderId, token, offset);
    if (offset === 0) {
      if (data.Name) folderName = data.Name;
      if (Array.isArray(data.Folders)) subfolders = data.Folders;
    }

    const files = Array.isArray(data.Files) ? data.Files : [];
    for (const f of files) {
      if (ctx.fileCount >= MAX_FILES) break;
      if (!f.FileId || seenIds.has(f.FileId)) continue;
      seenIds.add(f.FileId);
      ctx.fileCount++;
      ctx.results.push({
        folderLabel: folderName,
        name: f.Name,
        downloadLink: f.DownloadLink,
        sourceUrl,
      });
    }

    const total = typeof data.TotalFiles === 'number' ? data.TotalFiles : files.length;
    offset += files.length;
    if (files.length === 0 || offset >= total || ctx.fileCount >= MAX_FILES) break;
  }

  if (recursive && subfolders.length) {
    for (let i = 0; i < subfolders.length; i += FOLDER_CONCURRENCY) {
      const batch = subfolders.slice(i, i + FOLDER_CONCURRENCY);
      await Promise.all(
        batch.map((sub) => {
          const subId = sub.FolderID || sub.ID;
          if (!subId) return Promise.resolve();
          const label = `${folderName} / ${sub.Name || subId}`;
          return walkFolder(subId, sourceUrl, recursive, ctx, depth + 1, label).catch((err) => {
            ctx.errors.push(`Failed subfolder "${sub.Name || subId}": ${err.message}`);
          });
        })
      );
    }
  }
}

async function extractSingleFile(fileId, sourceUrl, ctx) {
  const pageUrl = `https://${OD_HOST}/f/${fileId}`;
  const res = await fetchWithTimeout(pageUrl, { headers: { 'User-Agent': 'Mozilla/5.0' } });
  if (!res.ok) throw new Error(`Failed to load ${pageUrl} (${res.status})`);
  const html = await res.text();
  const titleMatch = html.match(/<title>([\s\S]*?)<\/title>/);
  if (!titleMatch) throw new Error('Could not find file name on page');
  let name = titleMatch[1].trim();
  name = name.replace(/\s*-\s*OpenDrive\s*$/, '');
  const hasDownloadHref = new RegExp(`href="/download/${fileId}"`).test(html);
  if (!hasDownloadHref) throw new Error('File is not publicly downloadable (may be private or removed)');
  ctx.fileCount++;
  ctx.results.push({
    folderLabel: null,
    name,
    downloadLink: `https://${OD_HOST}/download/${fileId}`,
    sourceUrl,
  });
}

function formatResults(results) {
  const lines = [];
  let currentLabel = Symbol('init');
  for (const r of results) {
    if (r.folderLabel !== currentLabel) {
      if (lines.length) lines.push('');
      if (r.folderLabel) lines.push(`=== ${r.folderLabel} ===`, '');
      currentLabel = r.folderLabel;
    }
    lines.push(r.name, r.downloadLink, '');
  }
  return lines.join('\n').trim() + '\n';
}

const extractLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 12,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many requests. Please wait a moment and try again.' },
});

app.post('/api/extract', extractLimiter, async (req, res) => {
  const { urls, recursive } = req.body || {};
  if (!Array.isArray(urls) || urls.length === 0) {
    return res.status(400).json({ error: 'Provide at least one od.lk link.' });
  }
  if (urls.length > MAX_URLS_PER_REQUEST) {
    return res.status(400).json({ error: `Max ${MAX_URLS_PER_REQUEST} links per request.` });
  }

  const parsed = urls.map((u) => ({ raw: u, parsed: parseOdLkUrl(u) }));
  const invalid = parsed.filter((p) => !p.parsed);

  const ctx = { results: [], errors: [], fileCount: 0 };
  for (const bad of invalid) {
    ctx.errors.push(`Not a valid od.lk /fl/ or /f/ link: ${bad.raw}`);
  }

  for (const { parsed: link } of parsed) {
    if (!link) continue;
    try {
      if (link.type === 'folder') {
        await walkFolder(link.id, link.sourceUrl, !!recursive, ctx, 0, null);
      } else {
        await extractSingleFile(link.id, link.sourceUrl, ctx);
      }
    } catch (err) {
      ctx.errors.push(`${link.sourceUrl}: ${err.message}`);
    }
  }

  res.json({
    count: ctx.results.length,
    text: formatResults(ctx.results),
    errors: ctx.errors,
    truncated: ctx.fileCount >= MAX_FILES,
  });
});

app.get('/healthz', (_req, res) => res.json({ ok: true }));

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`od-link-extractor listening on port ${PORT}`);
});
